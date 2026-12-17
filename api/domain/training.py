"""Training and security awareness (#31): the rules that both the router and the scheduler use.

Pure functions over a connection, like tasks_engine. The scheduler calls `mark_overdue` and
`queue_due_soon` once per tenant inside that tenant's scope; the router calls `open_next` and
`queue_mail`.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core import webhooks
from api.core.database import t
from api.core.util import add_days, add_months, now_iso, today_iso
from api.domain import email_outbox, email_templates

OPEN_STATUSES = ("ASSIGNED", "OVERDUE")

#: How far ahead of its due date an assignee hears about a training by email. Same window as
#: tasks, so the two kinds of reminder arrive on the same rhythm.
DUE_SOON_WINDOW_DAYS = 3


def _uid() -> str:
    return str(uuid.uuid4())


def person_login_user(conn, tenant_id: str, person_id: str | None) -> str | None:
    if not person_id:
        return None
    p = t("people")
    return conn.execute(select(p.c.user_id).where(
        p.c.id == person_id, p.c.tenant_id == tenant_id)).scalar()


def assignee_email(conn, tenant_id: str, person_id: str) -> str | None:
    """The login's email when the person has one (that is where they read mail for the app),
    otherwise the person record's email, which every person has."""
    p, users = t("people"), t("users")
    row = conn.execute(
        select(p.c.email, users.c.email.label("login_email"))
        .select_from(p.outerjoin(users, users.c.id == p.c.user_id))
        .where(p.c.id == person_id, p.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        return None
    return row["login_email"] or row["email"]


def queue_mail(conn, *, tenant_id: str, assignment_id: str, person_id: str,
               training_title: str, due_at: str | None, kind: str) -> bool:
    """Queue one training mail. A no-op (returns False) whenever mail is off."""
    recipient = assignee_email(conn, tenant_id, person_id)
    due_on = due_at[:10] if due_at else None
    if kind == "assigned":
        subject, body = email_templates.training_assigned(training_title, due_on)
    elif kind == "due_soon":
        subject, body = email_templates.training_due_soon(training_title, due_on or "")
    elif kind == "overdue":
        subject, body = email_templates.training_overdue(training_title, due_on or "")
    else:  # pragma: no cover - programming error
        raise ValueError(kind)
    return email_outbox.enqueue(
        conn, tenant_id=tenant_id, recipient=recipient, subject=subject, body=body,
        template=f"training_{kind}", dedupe_key=f"training_{kind}:{assignment_id}:{recipient}",
        entity_type="training_assignment", entity_id=assignment_id)


def next_due_date(due_at: str | None, completed_on: str, cadence_months: int | None) -> str | None:
    """The next cycle is anchored on the previous DUE date, so finishing early does not pull the
    schedule forward (same rule as tasks_engine.complete_run). Only an assignment that never had
    a due date falls back to the completion date."""
    if not cadence_months:
        return None
    return add_months((due_at or completed_on)[:10], cadence_months)


def open_next(conn, *, tenant_id: str, training_id: str, person_id: str, due_at: str,
              assigned_by_user_id: str | None) -> str | None:
    """Open the next recurring assignment. Returns its id, or None when nothing was opened:
    the training is retired, the person is no longer active, or that cycle already exists."""
    tr, p, ta = t("trainings"), t("people"), t("training_assignments")
    training = conn.execute(select(tr.c.status, tr.c.title).where(
        tr.c.id == training_id, tr.c.tenant_id == tenant_id)).mappings().first()
    if training is None or training["status"] != "ACTIVE":
        return None
    person = conn.execute(select(p.c.state, p.c.contract_end_date).where(
        p.c.id == person_id, p.c.tenant_id == tenant_id)).mappings().first()
    if person is None or not is_active(person):
        return None
    new_id = _uid()
    row = conn.execute(pg_insert(ta).values(
        id=new_id, tenant_id=tenant_id, training_id=training_id, person_id=person_id,
        due_at=due_at, status="ASSIGNED", assigned_by_user_id=assigned_by_user_id,
        created_at=now_iso(), updated_at=now_iso(),
    ).on_conflict_do_nothing(index_elements=["training_id", "person_id", "due_at"])
      .returning(ta.c.id)).first()
    if row is None:
        return None
    queue_mail(conn, tenant_id=tenant_id, assignment_id=new_id, person_id=person_id,
               training_title=training["title"], due_at=due_at, kind="assigned")
    return new_id


def is_active(person: dict, today: str | None = None) -> bool:
    """Contract dates win over the stored flag, as in people._effective."""
    if person.get("state") == "INACTIVE":
        return False
    end = person.get("contract_end_date")
    return not (end and str(end)[:10] < (today or today_iso()))


def mark_overdue(conn, tenant_id: str, today: str | None = None) -> int:
    """Flip ASSIGNED assignments past their due date to OVERDUE, notify the assignee (if they
    have a login) and the training's owner (if they have one, and are someone else), queue the
    overdue mail and emit `training.overdue`. Retired trainings are left alone: retiring is how
    an editor says "stop chasing this"."""
    today = today or today_iso()
    ta, tr, p = t("training_assignments"), t("trainings"), t("people")
    due = conn.execute(
        select(ta.c.id, ta.c.person_id, ta.c.due_at, ta.c.training_id, tr.c.title,
               tr.c.owner_person_id, p.c.full_name)
        .join(tr, (tr.c.id == ta.c.training_id) & (tr.c.tenant_id == ta.c.tenant_id))
        .join(p, (p.c.id == ta.c.person_id) & (p.c.tenant_id == ta.c.tenant_id))
        .where(ta.c.tenant_id == tenant_id, ta.c.status == "ASSIGNED",
               ta.c.due_at.isnot(None), func.substr(ta.c.due_at, 1, 10) < today,
               tr.c.status == "ACTIVE")
    ).mappings().all()
    notes = t("notifications")
    for r in due:
        conn.execute(update(ta).where(ta.c.id == r["id"], ta.c.tenant_id == tenant_id)
                     .values(status="OVERDUE"))
        assignee_user = person_login_user(conn, tenant_id, r["person_id"])
        owner_user = person_login_user(conn, tenant_id, r["owner_person_id"])
        recipients = [(assignee_user, f"Training overdue: {r['title']}")]
        if owner_user != assignee_user:
            recipients.append((owner_user, f"Training overdue: {r['full_name']} · {r['title']}"))
        for uid_, title in recipients:
            if uid_:
                conn.execute(insert(notes).values(
                    id=_uid(), tenant_id=tenant_id, user_id=uid_, type="training_overdue",
                    title=title, entity_type="training_assignment", entity_id=r["id"],
                    created_at=now_iso()))
        queue_mail(conn, tenant_id=tenant_id, assignment_id=r["id"], person_id=r["person_id"],
                   training_title=r["title"], due_at=r["due_at"], kind="overdue")
        webhooks.emit(conn, tenant_id=tenant_id, event_type="training.overdue",
                      data={"assignment_id": r["id"], "training_id": r["training_id"],
                            "title": r["title"], "person_id": r["person_id"],
                            "due_at": r["due_at"]})
    return len(due)


def queue_due_soon(conn, tenant_id: str, today: str | None = None) -> int:
    """Queue a due-soon mail for each open assignment due within the window. The outbox's dedupe
    key means each assignment gets exactly one, however many passes see it."""
    today = today or today_iso()
    horizon = add_days(today, DUE_SOON_WINDOW_DAYS)
    ta, tr = t("training_assignments"), t("trainings")
    rows = conn.execute(
        select(ta.c.id, ta.c.person_id, ta.c.due_at, tr.c.title)
        .join(tr, (tr.c.id == ta.c.training_id) & (tr.c.tenant_id == ta.c.tenant_id))
        .where(ta.c.tenant_id == tenant_id, ta.c.status == "ASSIGNED",
               func.substr(ta.c.due_at, 1, 10) >= today,
               func.substr(ta.c.due_at, 1, 10) <= horizon, tr.c.status == "ACTIVE")
    ).mappings().all()
    for r in rows:
        queue_mail(conn, tenant_id=tenant_id, assignment_id=r["id"], person_id=r["person_id"],
                   training_title=r["title"], due_at=r["due_at"], kind="due_soon")
    return len(rows)
