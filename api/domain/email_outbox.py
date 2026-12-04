"""Outbox for outbound email (#26).

Two steps, deliberately split:

1. `enqueue(conn, ...)` runs inside the caller's transaction. It writes a `pending` row, so the
   mail commits or rolls back together with the task or approval that caused it.
2. `dispatch_pending()` runs after that commit. It claims pending rows and sends them. A mail
   failure is recorded on the row and never raised to the caller.

When mail is not configured, `enqueue` writes nothing: enabling mail later must not replay
reminders for runs that went overdue while it was off.
"""

from __future__ import annotations

from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core import mailer
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import now_iso


def enqueue(conn, *, tenant_id: str, recipient: str | None, subject: str, body: str,
            template: str, dedupe_key: str, entity_type: str | None = None,
            entity_id: str | None = None) -> bool:
    """Queue one message. Returns True only when a new row was written.

    The unique (tenant_id, dedupe_key) index makes a repeat enqueue a silent no-op, which is
    how each reminder or approval mail goes out once even if the trigger runs again.
    """
    if not mailer.is_configured() or not recipient:
        return False
    # RETURNING rather than rowcount: psycopg reports -1 for ON CONFLICT DO NOTHING.
    table = t("email_deliveries")
    row = conn.execute(pg_insert(table).values(
        tenant_id=tenant_id, recipient=recipient, subject=subject, body=body,
        template=template, entity_type=entity_type, entity_id=entity_id,
        dedupe_key=dedupe_key, status="pending", attempts=0, created_at=now_iso(),
    ).on_conflict_do_nothing(index_elements=["tenant_id", "dedupe_key"])
      .returning(table.c.id)).first()
    return row is not None


def person_email(conn, tenant_id: str, person_id: str | None) -> str | None:
    if not person_id:
        return None
    ppl = t("people")
    return conn.execute(select(ppl.c.email).where(
        ppl.c.id == person_id, ppl.c.tenant_id == tenant_id)).scalar()


def task_assignee_email(conn, tenant_id: str, member_id: str | None,
                        person_id: str | None) -> str | None:
    """A task's assignee: the member's login email first, then a person record's email."""
    if member_id:
        members, users = t("tenant_members"), t("users")
        email = conn.execute(
            select(users.c.email)
            .join(members, members.c.user_id == users.c.id)
            .where(members.c.id == member_id, members.c.tenant_id == tenant_id)
        ).scalar()
        if email:
            return email
    return person_email(conn, tenant_id, person_id)


def dispatch_pending(limit: int = 50) -> int:
    """Send up to `limit` pending messages. Returns how many were sent successfully.

    Rows are claimed with FOR UPDATE SKIP LOCKED so two dispatchers never send the same row.
    A row left in `sending` by a crash mid-send is not retried automatically; it is visible
    in the table for a human to decide on.

    The outbox is RLS-protected and there is no bypass role (#25), so a caller with no tenant
    scope (the scheduler, a background task after the request scope is gone) would see no rows.
    Walk every tenant and dispatch inside that tenant's scope. A caller that already has a
    scope still sends every tenant's queued mail; sending is server-side and is not returned
    to the caller.
    """
    if not mailer.is_configured():
        return 0
    with engine.connect() as conn:
        tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    sent = 0
    for tid in tenant_ids:
        with tenant_scope(tid):
            sent += _dispatch_pending_in_scope(limit)
    return sent


def _dispatch_pending_in_scope(limit: int) -> int:
    with engine.begin() as conn:
        claimed = conn.execute(text(
            "UPDATE email_deliveries SET status = 'sending', attempts = attempts + 1 "
            "WHERE id IN (SELECT id FROM email_deliveries WHERE status = 'pending' "
            "ORDER BY created_at LIMIT :n FOR UPDATE SKIP LOCKED) "
            "RETURNING id, recipient, subject, body"), {"n": limit}).mappings().all()

    adapter = mailer.get_adapter()
    sent = 0
    for row in claimed:
        status, error = "sent", None
        try:
            adapter.send(mailer.OutgoingMail(to=row["recipient"], subject=row["subject"],
                                             body=row["body"]))
            sent += 1
        except Exception as e:  # noqa: BLE001 — a mail failure must never reach the caller
            status, error = "failed", f"{type(e).__name__}: {e}"[:500]
            logger.warning(f"email {row['id']} not sent: {error}")
        with engine.begin() as conn:
            conn.execute(update(t("email_deliveries"))
                         .where(t("email_deliveries").c.id == row["id"])
                         .values(status=status, error=error,
                                 sent_at=now_iso() if status == "sent" else None))
    return sent
