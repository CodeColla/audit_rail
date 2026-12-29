"""Outbound webhooks (#30): AuditRail calls a URL the customer registers.

Three moving parts, kept apart on purpose:

* `emit()` runs INSIDE the caller's transaction. It only writes `webhook_deliveries` rows, under
  a SAVEPOINT, so the event commits or rolls back with the change it describes, and a failure
  here can never fail the caller (same rule as `activity.log`).
* `flush_due_deliveries()` is the worker. The scheduler runs it; it is the only code that makes
  HTTP calls, so a slow customer URL cannot stall a request.
* The pure helpers (`sign`, `build_body`, `plan_after_attempt`) hold the rules that tests pin.

Delivery is at-least-once. A receiver that sees the same `X-AuditRail-Delivery` twice must treat
the second as a duplicate.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import secrets
import urllib.error
import urllib.request
import uuid
from typing import Callable

from sqlalchemy import and_, exists, insert, select, update

from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import now_iso

EVENT_TYPES: tuple[str, ...] = (
    "task.overdue",
    "task.completed",
    "document.submitted_for_approval",
    "document.approved",
    "document.published",
    "document.signed",
    "evidence.uploaded",
    "evidence.expired",
    "answer_library.approved",
    "trust_access.requested",
    "trust_access.granted",
    "trust_access.revoked",
    "soa.exported",
    "training.completed",
    "training.overdue",
    "access_review.completed",
    "certificate.expiring",
    # [1.4.0 #69]
    "vulnerability.sla_breached",
    "vulnerability.scan_completed",
    # [1.4.0 #37]
    "control_test.failed",
    "control_test.drifted",
    # [1.5.0 #34]
    # ids and references only in these payloads: never requester PII.
    "rights_request.overdue",
    "dpia.approved",
    # [1.5.0 #35]
    "vendor_questionnaire.submitted",
    "vendor_assessment.reviewed",
    # [1.6.0 #85]
    # ids only: never account names or emails.
    "access_grant.revoked",
    # [1.6.0 #86]
    "scope_profile.updated",
    "soa_proposal.applied",
)

#: Sent by the "test ping" action only. Not subscribable, and it never counts toward auto-disable.
TEST_EVENT = "webhook.test"

MAX_ATTEMPTS = 3
#: Seconds to wait before attempt 2 and before attempt 3. Documented in the UI and the API docs.
RETRY_DELAYS_SECONDS: tuple[int, ...] = (60, 300)
#: This many FAILED deliveries in a row (no success in between) switch the endpoint off.
DISABLE_AFTER_CONSECUTIVE_FAILURES = 5
REQUEST_TIMEOUT_SECONDS = 5
#: A claimed delivery is invisible to other workers for this long. A crash mid-send therefore
#: retries later rather than being lost.
CLAIM_LEASE_SECONDS = 120
SIGNATURE_HEADER = "X-AuditRail-Signature"


# ── pure helpers ────────────────────────────────────────────────────────────────────────

def new_signing_secret() -> str:
    return secrets.token_urlsafe(32)


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify(secret: str, body: bytes, header_value: str) -> bool:
    """What a receiver does. Lives here so the tests and the docs use one definition."""
    return hmac.compare_digest(sign(secret, body), header_value or "")


def build_body(*, event_id: str, event_type: str, tenant_id: str, created_at: str,
               data: dict) -> str:
    # sort_keys + compact separators make the bytes deterministic for a given event.
    return json.dumps({"id": event_id, "type": event_type, "tenant_id": tenant_id,
                       "created_at": created_at, "data": data},
                      sort_keys=True, separators=(",", ":"), default=str)


def _add_seconds(iso_ts: str, seconds: int) -> str:
    base = dt.datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ")
    return (base + dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def plan_after_attempt(attempts_so_far: int, ok: bool) -> tuple[str, int]:
    """Decide what happens after a try. `attempts_so_far` counts this try too.

    Returns (outcome, delay_seconds): outcome is DELIVERED, RETRY (delay until the next try)
    or FAILED (no tries left).
    """
    if ok:
        return "DELIVERED", 0
    if attempts_so_far >= MAX_ATTEMPTS:
        return "FAILED", 0
    return "RETRY", RETRY_DELAYS_SECONDS[attempts_so_far - 1]


def should_disable(consecutive_failures: int) -> bool:
    return consecutive_failures >= DISABLE_AFTER_CONSECUTIVE_FAILURES


# ── HTTP ────────────────────────────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is a failure. Following it would send the signed body to a URL the customer did not
    register, and would hide the misconfiguration from them."""

    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int | None, str | None]:
    """Returns (status, error). Exactly one is set, except a 2xx/4xx/5xx status with no error text."""
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with _OPENER.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            return resp.status, None
    except urllib.error.HTTPError as e:
        return e.code, None if e.code < 300 else f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001 — any transport failure is a failed attempt
        return None, f"{e.__class__.__name__}: {str(e)[:300]}"


Poster = Callable[[str, bytes, dict[str, str]], tuple[int | None, str | None]]


def _send(endpoint: dict, delivery_id: str, event_type: str, body: str,
          post: Poster) -> tuple[bool, int | None, str | None]:
    raw = body.encode()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "AuditRail-Webhooks/1",
        "X-AuditRail-Event": event_type,
        "X-AuditRail-Delivery": delivery_id,
        SIGNATURE_HEADER: sign(endpoint["signing_secret"], raw),
    }
    status, error = post(endpoint["url"], raw, headers)
    ok = status is not None and 200 <= status < 300 and error is None
    return ok, status, error


# ── enqueue (called from request and maintenance transactions) ───────────────────────────

def emit(conn, *, tenant_id: str, event_type: str, data: dict) -> int:
    """Queue one delivery per ACTIVE endpoint of this tenant that subscribes to `event_type`.

    Runs in the caller's transaction. Returns how many were queued. Never raises.
    """
    if event_type not in EVENT_TYPES:
        logger.error(f"webhooks.emit called with unknown event type {event_type!r}")
        return 0
    try:
        with conn.begin_nested():  # SAVEPOINT: a failure here rolls back only this block
            eps = t("webhook_endpoints")
            endpoints = conn.execute(select(eps.c.id, eps.c.event_types).where(
                eps.c.tenant_id == tenant_id, eps.c.status == "ACTIVE")).mappings().all()
            subscribed = [e["id"] for e in endpoints if event_type in (e["event_types"] or [])]
            now = now_iso()
            dl = t("webhook_deliveries")
            for endpoint_id in subscribed:
                event_id = str(uuid.uuid4())
                conn.execute(insert(dl).values(
                    id=event_id, tenant_id=tenant_id, endpoint_id=endpoint_id,
                    event_type=event_type,
                    payload=build_body(event_id=event_id, event_type=event_type,
                                       tenant_id=tenant_id, created_at=now, data=data),
                    status="PENDING", attempts=0, next_attempt_at=now, created_at=now))
            return len(subscribed)
    except Exception as e:  # noqa: BLE001 — the change must still commit
        logger.error(f"webhooks.emit failed for {event_type} in tenant {tenant_id}: {e}")
        return 0


def fire_expired_evidence(conn, today: str) -> int:
    """evidence.expired: each (evidence, valid_until) fires once. Renewing valid_until starts a
    new cycle, and the new expiry fires again. Expiries that pass while nobody is subscribed are
    marked anyway, so subscribing later does not replay history."""
    ev, marks = t("evidence"), t("webhook_expiry_marks")
    due = conn.execute(select(ev.c.id, ev.c.tenant_id, ev.c.title, ev.c.valid_until).where(
        ev.c.state == "FULFILLED",
        ev.c.valid_until.isnot(None), ev.c.valid_until < today,
        ~exists().where(and_(marks.c.evidence_id == ev.c.id,
                             marks.c.valid_until == ev.c.valid_until)),
    )).mappings().all()
    for r in due:
        conn.execute(insert(marks).values(tenant_id=r["tenant_id"], evidence_id=r["id"],
                                          valid_until=r["valid_until"], fired_at=now_iso()))
        emit(conn, tenant_id=r["tenant_id"], event_type="evidence.expired",
             data={"evidence_id": r["id"], "title": r["title"],
                   "valid_until": r["valid_until"]})
    return len(due)


# ── the worker ───────────────────────────────────────────────────────────────────────────

def _record_attempt(conn, *, tenant_id: str, delivery_id: str, attempt: int,
                    status: int | None, error: str | None, now: str) -> None:
    conn.execute(insert(t("webhook_delivery_attempts")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, delivery_id=delivery_id, attempt=attempt,
        response_status=status, error=error, attempted_at=now))


def _finish_endpoint(conn, endpoint_id: str, *, ok: bool, now: str) -> None:
    eps = t("webhook_endpoints")
    ep = conn.execute(select(eps.c.consecutive_failures).where(eps.c.id == endpoint_id)
                      ).mappings().first()
    if ep is None:
        return
    if ok:
        conn.execute(update(eps).where(eps.c.id == endpoint_id).values(
            consecutive_failures=0))
        return
    failures = ep["consecutive_failures"] + 1
    values = {"consecutive_failures": failures, "updated_at": now}
    if should_disable(failures):
        values.update(status="DISABLED", disabled_reason=(
            f"Disabled automatically after {failures} failed deliveries in a row. "
            "Fix the URL, then re-enable it."))
    conn.execute(update(eps).where(eps.c.id == endpoint_id).values(**values))


def flush_due_deliveries(*, now: str | None = None, post: Poster = http_post,
                         limit: int = 50) -> int:
    """Send every delivery that is due. Returns how many attempts were made.

    webhook_deliveries is RLS-protected and the scheduler has no caller tenant (#25: no bypass
    role). Walk tenants and flush each one inside its own scope.
    """
    now = now or now_iso()
    with engine.connect() as conn:
        tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    sent = 0
    for tid in tenant_ids:
        with tenant_scope(tid):
            sent += _flush_due_deliveries_in_scope(now=now, post=post, limit=limit)
    return sent


def _flush_due_deliveries_in_scope(*, now: str, post: Poster, limit: int) -> int:
    dl, eps = t("webhook_deliveries"), t("webhook_endpoints")
    with engine.begin() as conn:  # claim: short transaction, no HTTP inside it
        claimed = [dict(r) for r in conn.execute(
            select(dl).where(dl.c.status == "PENDING", dl.c.next_attempt_at <= now)
            .order_by(dl.c.next_attempt_at).limit(limit)
            .with_for_update(skip_locked=True)).mappings().all()]
        for r in claimed:
            conn.execute(update(dl).where(dl.c.id == r["id"]).values(
                next_attempt_at=_add_seconds(now, CLAIM_LEASE_SECONDS)))
    sent = 0
    for r in claimed:
        with engine.begin() as conn:
            endpoint = conn.execute(select(eps).where(eps.c.id == r["endpoint_id"])
                                    ).mappings().first()
            if endpoint is None or endpoint["status"] != "ACTIVE":
                conn.execute(update(dl).where(dl.c.id == r["id"]).values(
                    status="FAILED", last_error="endpoint disabled or removed"))
                continue
            attempt_no = r["attempts"] + 1
            ok, status, error = _send(dict(endpoint), r["id"], r["event_type"],
                                      r["payload"], post)
            sent += 1
            _record_attempt(conn, tenant_id=r["tenant_id"], delivery_id=r["id"],
                            attempt=attempt_no, status=status, error=error, now=now)
            outcome, delay = plan_after_attempt(attempt_no, ok)
            values = {"attempts": attempt_no, "last_error": None if ok else (
                error or f"HTTP {status}")}
            if outcome == "DELIVERED":
                values.update(status="DELIVERED", delivered_at=now)
            elif outcome == "RETRY":
                values.update(next_attempt_at=_add_seconds(now, delay))
            else:
                values.update(status="FAILED")
            conn.execute(update(dl).where(dl.c.id == r["id"]).values(**values))
            if outcome != "RETRY":
                _finish_endpoint(conn, r["endpoint_id"], ok=ok, now=now)
    return sent


def send_test(endpoint: dict, *, post: Poster = http_post) -> dict:
    """The "test ping": one synchronous try, recorded like any delivery, not counted toward
    auto-disable. Returns what the admin needs to see."""
    now = now_iso()
    event_id = str(uuid.uuid4())
    body = build_body(event_id=event_id, event_type=TEST_EVENT,
                      tenant_id=endpoint["tenant_id"], created_at=now,
                      data={"message": "AuditRail test ping"})
    ok, status, error = _send(endpoint, event_id, TEST_EVENT, body, post)
    with engine.begin() as conn:
        conn.execute(insert(t("webhook_deliveries")).values(
            id=event_id, tenant_id=endpoint["tenant_id"], endpoint_id=endpoint["id"],
            event_type=TEST_EVENT, payload=body,
            status="DELIVERED" if ok else "FAILED", attempts=1, next_attempt_at=now,
            last_error=None if ok else (error or f"HTTP {status}"),
            created_at=now, delivered_at=now if ok else None))
        _record_attempt(conn, tenant_id=endpoint["tenant_id"], delivery_id=event_id,
                        attempt=1, status=status, error=error, now=now)
    return {"ok": ok, "response_status": status, "error": error, "delivery_id": event_id}
