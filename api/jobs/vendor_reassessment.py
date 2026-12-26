"""#35 — periodic vendor reassessment: reminders at 60, 30 and 0 days, and a task at 30.

For each ACTIVE vendor, its latest DECIDED assessment (outcome set) with an expiry: once the
expiry is within 60, 30 or 0 days (0 includes "already expired"), the vendor's security owner
gets an in-app notification — the Super Admin when the owner has no login, because
notifications.user_id is NOT NULL — and an outbox email that `email_outbox.enqueue` silently
skips while SMTP is off. Each (assessment, expiry date, threshold) fires once
(vendor_reassessment_marks); a pass that reaches several thresholds at once records each but
rings one bell, for the tightest. At 30 days it also opens one "Reassess {vendor}" task
(uq_vat_reassess), due on the expiry date.

A vendor that already has an open questionnaire (draft, sent or submitted) is being reassessed,
so it is skipped. Runs daily, each tenant in its own `tenant_scope` (see api/jobs/__init__.py).
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import insert, select

from api.core import activity
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import now_iso, today_iso
from api.domain import email_outbox
from api.domain import vendor_assessments as va

THRESHOLDS = (60, 30, 0)
TASK_AT_DAYS = 30


def _days_left(expires_at: str, today: dt.date) -> int:
    return (dt.date.fromisoformat(expires_at[:10]) - today).days


def run_for_tenant(conn, tenant_id: str, today: str | None = None) -> dict:
    day = dt.date.fromisoformat((today or today_iso())[:10])
    tp, asm, vq = t("third_parties"), t("third_party_assessments"), t("vendor_questionnaires")
    marks, vat = t("vendor_reassessment_marks"), t("vendor_assessment_tasks")
    vendors = {r["id"]: dict(r) for r in conn.execute(select(tp).where(
        tp.c.tenant_id == tenant_id, tp.c.status == "ACTIVE")).mappings()}
    if not vendors:
        return {"notified": 0, "tasks_created": 0}
    busy = set(conn.execute(select(vq.c.third_party_id).where(
        vq.c.tenant_id == tenant_id, vq.c.status.in_(("DRAFT", "SENT", "SUBMITTED")))).scalars())
    latest: dict[str, dict] = {}
    for r in conn.execute(select(asm).where(
            asm.c.tenant_id == tenant_id, asm.c.outcome.isnot(None),
            asm.c.third_party_id.in_(list(vendors)))
            .order_by(asm.c.assessed_at.desc().nullslast(), asm.c.expires_at.desc().nullslast(),
                      asm.c.created_at.desc())).mappings():
        latest.setdefault(r["third_party_id"], dict(r))
    notified = tasks = 0
    for tp_id, a in latest.items():
        if tp_id in busy or not a["expires_at"]:
            continue
        left = _days_left(a["expires_at"], day)
        crossed = [th for th in THRESHOLDS if left <= th]
        if not crossed:
            continue
        vendor = vendors[tp_id]
        seen = set(conn.execute(select(marks.c.threshold_days).where(
            marks.c.tenant_id == tenant_id, marks.c.third_party_assessment_id == a["id"],
            marks.c.expires_at == a["expires_at"])).scalars())
        new = [th for th in crossed if th not in seen]
        now = now_iso()
        for th in new:
            conn.execute(insert(marks).values(tenant_id=tenant_id, third_party_assessment_id=a["id"],
                                              expires_at=a["expires_at"], threshold_days=th,
                                              notified_at=now))
        if new:
            tightest = min(new)
            if left < 0:
                title = f"Vendor assessment expired {-left} day{'s' if left != -1 else ''} ago: {vendor['name']}"
            elif left == 0:
                title = f"Vendor assessment expires today: {vendor['name']}"
            else:
                title = f"Vendor reassessment due in {left} day{'s' if left != 1 else ''}: {vendor['name']}"
            body = (f"The security assessment of {vendor['name']} "
                    f"{'expired' if left < 0 else 'expires'} on {a['expires_at'][:10]}. Start a "
                    "questionnaire from the vendor's page to reassess it.")
            user_id, email = va.recipient(conn, tenant_id, vendor["security_owner_person_id"])
            notified += va.notify(conn, tenant_id, [user_id], type_="vendor_reassessment_due",
                                  title=title, body=body, entity_type="third_party", entity_id=tp_id)
            email_outbox.enqueue(
                conn, tenant_id=tenant_id, recipient=email, subject=title, body=body,
                template="vendor_reassessment_due",
                dedupe_key=f"vendor-reassess:{a['id']}:{a['expires_at'][:10]}:{tightest}",
                entity_type="third_party", entity_id=tp_id)
        if left <= TASK_AT_DAYS and conn.execute(select(vat.c.task_id).where(
                vat.c.tenant_id == tenant_id, vat.c.third_party_assessment_id == a["id"],
                vat.c.kind == "REASSESSMENT")).first() is None:
            with conn.begin_nested():
                va.create_task(
                    conn, tenant_id, title=f"Reassess {vendor['name']}",
                    description=(f"The security assessment of {vendor['name']} expires on "
                                 f"{a['expires_at'][:10]}. Send a vendor questionnaire, review it and "
                                 "record the decision before then."),
                    assignee=vendor["security_owner_person_id"], due=a["expires_at"][:10], tp_id=tp_id,
                    assessment_id=a["id"], answer_id=None, kind="REASSESSMENT")
            tasks += 1
    return {"notified": notified, "tasks_created": tasks}


def run_daily(today: str | None = None) -> None:
    """Scheduler entry point: every tenant, each in its own scope."""
    with engine.connect() as conn:
        tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    for tid in tenant_ids:
        try:
            with tenant_scope(tid), engine.begin() as conn:
                result = run_for_tenant(conn, tid, today)
        except Exception as e:  # noqa: BLE001 — one tenant's failure must not stop the others
            logger.error(f"vendor reassessment job failed for tenant {tid}: {e!r}")
            continue
        if any(result.values()):
            activity.log(tenant_id=tid, actor_user_id=None, action="vendor_reassessment.daily_run",
                         entity_type="third_party", detail=result)
    email_outbox.dispatch_pending()


JOBS = [(run_daily, {"trigger": "cron", "hour": 6, "minute": 20,
                     "max_instances": 1, "coalesce": True})]
