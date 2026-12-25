"""#68 — 90/60/30/0-day expiry alerts for certificates, licences and subscriptions.

Runs from `run_maintenance` inside each tenant's `tenant_scope`, so RLS filters it exactly like a
request; it also filters on `tenant_id` itself, as every query here must.

Each (certificate, expiry_date, threshold) alerts once: `certificate_expiry_marks` records it.
Changing the expiry date (a corrected date, an extension) starts a fresh cycle, because the mark
is keyed by the date. A record that reaches several thresholds in one pass — one created 20 days
before it expires, or one the scheduler had not seen for a while — gets a mark for each, but a
single notification for the tightest: three bells about one certificate in one go is noise.

Delivery: an in-app notification (the bell), the `certificate.expiring` webhook, and an outbox
email that `email_outbox.enqueue` silently skips while SMTP is not configured (prod in 1.4.0).
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import insert, select

from api.core import webhooks
from api.core.database import t
from api.core.util import now_iso
from api.domain import certificates as certs
from api.domain import email_outbox

KIND_LABEL = {"TLS_CERTIFICATE": "TLS certificate", "SOFTWARE_LICENSE": "Software licence",
              "SUBSCRIPTION": "Subscription", "OTHER": "Record"}


def _recipient(conn, tenant_id: str, owner_person_id: str | None) -> tuple[str | None, str | None]:
    """(user_id to notify in-app, email address for the outbox).

    The renewal owner's own login when they have one in this organisation; otherwise the Super
    Admin, because `notifications.user_id` is NOT NULL and an alert nobody sees is worthless.
    An owner without a login still gets the email at their person address.
    """
    ppl, users = t("people"), t("users")
    person = None
    if owner_person_id:
        person = conn.execute(select(ppl.c.user_id, ppl.c.email).where(
            ppl.c.id == owner_person_id, ppl.c.tenant_id == tenant_id)).mappings().first()
    user_id = person["user_id"] if person else None
    if not user_id:
        user_id = conn.execute(select(t("tenants").c.super_admin_user_id).where(
            t("tenants").c.id == tenant_id)).scalar()
    email = person["email"] if person else None
    if not email and user_id:
        email = conn.execute(select(users.c.email).where(users.c.id == user_id)).scalar()
    return user_id, email


def _wording(name: str, kind: str, left: int, expiry: str) -> tuple[str, str]:
    what = KIND_LABEL.get(kind, "Record")
    if left < 0:
        title = f"Expired {-left} day{'s' if left != -1 else ''} ago: {name}"
    elif left == 0:
        title = f"Expires today: {name}"
    else:
        title = f"Expires in {left} day{'s' if left != 1 else ''}: {name}"
    body = (f"{what} \"{name}\" {'expired' if left < 0 else 'expires'} on {expiry[:10]}. "
            "Renew it, or retire the record if it is no longer needed.")
    return title, body


def check_certificate_expiries(conn, tenant_id: str, today: dt.date | str | None = None) -> int:
    """Alert on every newly reached threshold. Returns how many notifications were raised."""
    if isinstance(today, str):
        today = dt.date.fromisoformat(today[:10])
    today = today or certs.utc_today()
    cl, marks = t("certificates_licenses"), t("certificate_expiry_marks")
    rows = conn.execute(select(
        cl.c.id, cl.c.name, cl.c.kind, cl.c.expiry_date, cl.c.renewal_owner_person_id).where(
        cl.c.tenant_id == tenant_id, cl.c.lifecycle_status == "ACTIVE",
        cl.c.expiry_date.isnot(None))).mappings().all()
    if not rows:
        return 0
    seen = {(m["certificate_id"], m["expiry_date"], m["threshold_days"]) for m in conn.execute(
        select(marks.c.certificate_id, marks.c.expiry_date, marks.c.threshold_days).where(
            marks.c.tenant_id == tenant_id,
            marks.c.certificate_id.in_([r["id"] for r in rows]))).mappings()}

    raised = 0
    for r in rows:
        left = certs.days_left(r["expiry_date"], today)
        new = [th for th in certs.crossed_thresholds(left)
               if (r["id"], r["expiry_date"], th) not in seen]
        if not new:
            continue
        now = now_iso()
        for th in new:
            conn.execute(insert(marks).values(
                tenant_id=tenant_id, certificate_id=r["id"], expiry_date=r["expiry_date"],
                threshold_days=th, notified_at=now))
        tightest = min(new)
        title, body = _wording(r["name"], r["kind"], left, r["expiry_date"])
        user_id, email = _recipient(conn, tenant_id, r["renewal_owner_person_id"])
        if user_id:
            conn.execute(insert(t("notifications")).values(
                id=str(uuid.uuid4()), tenant_id=tenant_id, user_id=user_id,
                type="certificate_expiring", title=title, body=body,
                entity_type="certificate", entity_id=r["id"], created_at=now))
            raised += 1
        email_outbox.enqueue(
            conn, tenant_id=tenant_id, recipient=email, subject=title, body=body,
            template="certificate_expiring",
            dedupe_key=f"certificate-expiring:{r['id']}:{r['expiry_date'][:10]}:{tightest}",
            entity_type="certificate", entity_id=r["id"])
        webhooks.emit(conn, tenant_id=tenant_id, event_type="certificate.expiring", data={
            "certificate_id": r["id"], "name": r["name"], "kind": r["kind"],
            "expiry_date": r["expiry_date"], "days_left": left, "threshold_days": tightest})
    return raised
