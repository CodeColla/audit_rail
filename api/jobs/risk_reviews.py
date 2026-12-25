"""#66 — risk review and treatment reminders, run per tenant on the maintenance cadence.

  • `risk_review_due`: the risk owner's login hears about an OPEN risk's review 14 days before
    `next_review_at`, and again once it is overdue. Dedupe is `risks.review_reminded_for`:
    the due-soon notice stores the review date itself; the overdue notice stores the day it went
    out, which is later than the review date. So each notice goes out once per review date, and
    moving the date (a review, or an edit) re-arms both.
  • `risk_treatment_overdue`: an open treatment action past its due date notifies its owner's
    login once (`overdue_notified_at`); a new due date clears the marker (risk_assessment.py).

The owner is a Person, who may have no login. Then the organisation's Super Admin hears instead,
so an overdue item is never silent. Email goes through the outbox, which is a no-op while SMTP
is unset (prod in 1.4.0).
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import insert, select, update

from api.core.database import t
from api.core.util import now_iso, today_iso
from api.domain import email_outbox
from api.domain.email_templates import _link

REVIEW_REMINDER_DAYS = 14


def _recipient(conn, tenant_id: str, person_id: str | None) -> tuple[str | None, str | None]:
    """(user_id, email) to notify about something a person owns."""
    ppl, tn, u = t("people"), t("tenants"), t("users")
    if person_id:
        p = conn.execute(select(ppl.c.user_id, ppl.c.email).where(
            ppl.c.id == person_id, ppl.c.tenant_id == tenant_id)).first()
        if p and p[0]:
            return p[0], p[1]
    sa = conn.execute(select(tn.c.super_admin_user_id).where(tn.c.id == tenant_id)).scalar()
    if not sa:
        return None, None
    return sa, conn.execute(select(u.c.email).where(u.c.id == sa)).scalar()


def _notify(conn, *, tenant_id: str, user_id: str | None, email: str | None, kind: str,
            title: str, body: str, entity_id: str, dedupe_key: str) -> bool:
    if user_id:
        conn.execute(insert(t("notifications")).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, user_id=user_id, type=kind, title=title,
            body=body, entity_type="risk", entity_id=entity_id, created_at=now_iso()))
    email_outbox.enqueue(conn, tenant_id=tenant_id, recipient=email, subject=title,
                         body=f"{body}\n\nOpen it here: {_link(f'/risks/view/{entity_id}')}\n",
                         template=kind, dedupe_key=dedupe_key, entity_type="risk",
                         entity_id=entity_id)
    return bool(user_id)


def queue_review_reminders(conn, tenant_id: str, today: str | None = None) -> int:
    today = today or today_iso()
    horizon = (dt.date.fromisoformat(today) + dt.timedelta(days=REVIEW_REMINDER_DAYS)).isoformat()
    rk = t("risks")
    rows = conn.execute(select(rk.c.id, rk.c.title, rk.c.reference, rk.c.owner_person_id,
                               rk.c.next_review_at, rk.c.review_reminded_for)
                        .where(rk.c.tenant_id == tenant_id, rk.c.status == "OPEN",
                               rk.c.next_review_at.isnot(None))).mappings().all()
    sent = 0
    for r in rows:
        due = r["next_review_at"][:10]
        marker = (r["review_reminded_for"] or "")[:10]
        name = f"{r['reference']} {r['title']}" if r["reference"] else r["title"]
        if due < today:
            if marker and marker > due:
                continue                                    # overdue notice already sent
            title = f"Risk review overdue: {name}"
            body = f"The review of this risk was due on {due} and has not been recorded."
            stage, mark = "overdue", today
        elif due <= horizon:
            if marker and marker >= due:
                continue                                    # due-soon notice already sent
            title = f"Risk review due {due}: {name}"
            body = f"This risk is due for review on {due}."
            stage, mark = "due", due
        else:
            continue
        uid, email = _recipient(conn, tenant_id, r["owner_person_id"])
        _notify(conn, tenant_id=tenant_id, user_id=uid, email=email, kind="risk_review_due",
                title=title, body=body, entity_id=r["id"],
                dedupe_key=f"risk_review_due:{r['id']}:{due}:{stage}")
        conn.execute(update(rk).where(rk.c.id == r["id"], rk.c.tenant_id == tenant_id)
                     .values(review_reminded_for=mark))
        sent += 1
    return sent


def queue_treatment_overdue(conn, tenant_id: str, today: str | None = None) -> int:
    today = today or today_iso()
    rta, rk = t("risk_treatment_actions"), t("risks")
    rows = conn.execute(
        select(rta.c.id, rta.c.title, rta.c.due_at, rta.c.owner_person_id, rta.c.risk_id,
               rk.c.title.label("risk_title"), rk.c.owner_person_id.label("risk_owner"))
        .join(rk, (rk.c.id == rta.c.risk_id) & (rk.c.tenant_id == rta.c.tenant_id))
        .where(rta.c.tenant_id == tenant_id, rta.c.status.in_(("PLANNED", "IN_PROGRESS")),
               rta.c.due_at.isnot(None), rta.c.overdue_notified_at.is_(None))).mappings().all()
    sent = 0
    for a in rows:
        due = a["due_at"][:10]
        if due >= today:
            continue
        uid, email = _recipient(conn, tenant_id, a["owner_person_id"] or a["risk_owner"])
        _notify(conn, tenant_id=tenant_id, user_id=uid, email=email,
                kind="risk_treatment_overdue", title=f"Overdue treatment action: {a['title']}",
                body=f"This treatment action for the risk \"{a['risk_title']}\" was due on {due}.",
                entity_id=a["risk_id"], dedupe_key=f"risk_treatment_overdue:{a['id']}:{due}")
        conn.execute(update(rta).where(rta.c.id == a["id"], rta.c.tenant_id == tenant_id)
                     .values(overdue_notified_at=now_iso()))
        sent += 1
    return sent


def run(conn, tenant_id: str, today: str | None = None) -> dict[str, int]:
    """One maintenance pass for one tenant. The caller holds the tenant scope and transaction."""
    return {"reviews": queue_review_reminders(conn, tenant_id, today),
            "treatments": queue_treatment_overdue(conn, tenant_id, today)}
