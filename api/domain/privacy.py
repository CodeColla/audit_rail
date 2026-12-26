"""#34 — privacy registers: deadline math, reference numbering and the DPIA content hash.

Pure helpers plus a few small DB helpers the router and the deadline job share. Dates on a rights
request (received, due, extended due) are calendar dates, `YYYY-MM-DD`: a statutory "one month" or
"90 days" is counted in days, and the UI shows days.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from api.core.database import t
from api.core.util import now_iso

REGIMES = ("GDPR", "DPDP", "BOTH")
POLICY_REGIMES = ("GDPR", "DPDP")
OPEN_STATUSES = ("OPEN", "IN_PROGRESS", "EXTENDED")
CLOSED_STATUSES = ("COMPLETED", "REJECTED")
RR_STATUSES = OPEN_STATUSES + CLOSED_STATUSES
OUTCOMES = ("FULFILLED", "PARTIALLY_FULFILLED", "REFUSED", "WITHDRAWN")
PA_STATUSES = ("DRAFT", "ACTIVE", "RETIRED")
OUR_ROLES = ("CONTROLLER", "PROCESSOR", "JOINT_CONTROLLER")
TP_ROLES = ("PROCESSOR", "SUB_PROCESSOR", "JOINT_CONTROLLER", "RECIPIENT")
DPIA_KINDS = ("DPIA", "TIA")
DPIA_STATUSES = ("DRAFT", "IN_REVIEW", "APPROVED", "REJECTED", "SUPERSEDED")
DECIDED = ("APPROVED", "REJECTED", "SUPERSEDED")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
ANSWER_CHOICES = ("YES", "NO", "NA", "UNSURE")

#: Seed defaults (decision §8-3): GDPR one month (30 days) plus up to two more (60), DPDP 90 days
#: with no extension. A seed value, not legal advice; each organisation edits its own.
DEFAULT_POLICIES: dict[str, dict[str, int]] = {
    "GDPR": {"due_days": 30, "max_extension_days": 60, "reminder_days_before": 7},
    "DPDP": {"due_days": 90, "max_extension_days": 0, "reminder_days_before": 7},
}


def utc_today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def as_date(v: str | dt.date | None) -> dt.date | None:
    if v is None or isinstance(v, dt.date):
        return v
    return dt.date.fromisoformat(str(v)[:10])


# ── deadline policies ───────────────────────────────────────────────────────────────────

def ensure_policies(conn, tenant_id: str) -> dict[str, dict]:
    """Both regimes' policy rows, creating any missing one with the defaults (lazily, like #37's
    catalogue: a new organisation has none until it first asks)."""
    pol = t("privacy_deadline_policies")
    rows = {r["regime"]: dict(r) for r in conn.execute(
        select(pol).where(pol.c.tenant_id == tenant_id)).mappings()}
    for regime in POLICY_REGIMES:
        if regime in rows:
            continue
        vals = {"tenant_id": tenant_id, "regime": regime, "updated_at": now_iso(),
                **DEFAULT_POLICIES[regime]}
        try:
            with conn.begin_nested():
                conn.execute(insert(pol).values(**vals))
        except IntegrityError:
            pass  # a concurrent request created it first; read it back below
        rows[regime] = dict(conn.execute(select(pol).where(
            pol.c.tenant_id == tenant_id, pol.c.regime == regime)).mappings().one())
    return rows


def effective_policy(regime: str, policies: dict[str, dict]) -> dict[str, int]:
    """The deadline rule a request of `regime` follows. BOTH takes the stricter law: the
    shorter due period, the earlier latest-possible date once extended, and the earlier
    reminder (the larger reminder_days_before)."""
    if regime in POLICY_REGIMES:
        p = policies[regime]
        return {"due_days": p["due_days"], "max_extension_days": p["max_extension_days"],
                "reminder_days_before": p["reminder_days_before"]}
    if regime != "BOTH":
        raise ValueError(f"unknown regime {regime!r}")
    g, d = policies["GDPR"], policies["DPDP"]
    due = min(g["due_days"], d["due_days"])
    latest = min(g["due_days"] + g["max_extension_days"], d["due_days"] + d["max_extension_days"])
    return {"due_days": due, "max_extension_days": max(0, latest - due),
            "reminder_days_before": max(g["reminder_days_before"], d["reminder_days_before"])}


def due_date(received: str | dt.date, due_days: int) -> str:
    return (as_date(received) + dt.timedelta(days=due_days)).isoformat()


def latest_extension(due_at: str, max_extension_days: int) -> str:
    return (as_date(due_at) + dt.timedelta(days=max_extension_days)).isoformat()


def effective_due(row: dict) -> str:
    return (row.get("extended_due_at") or row["due_at"])[:10]


def derive(row: dict, today: dt.date | None = None) -> dict:
    """`effective_due`, `days_left` and `overdue` for one request. Only an open request can be
    overdue; a closed one records whether it was closed on time instead."""
    today = today or utc_today()
    due = as_date(effective_due(row))
    out = {"effective_due": due.isoformat()}
    if row["status"] in OPEN_STATUSES:
        left = (due - today).days
        out.update(days_left=left, overdue=left < 0, closed_on_time=None)
    else:
        done = as_date(row.get("completed_at"))
        out.update(days_left=None, overdue=False,
                   closed_on_time=None if done is None else done <= due)
    return out


def thresholds(reminder_days_before: int) -> list[int]:
    """The reminder points for one request, latest first: the policy reminder, T-1, T-0 and
    overdue (-1). A reminder of 0 or 1 day folds into the fixed points."""
    return sorted({reminder_days_before, 1, 0, -1}, reverse=True)


def crossed(days_left: int, reminder_days_before: int) -> list[int]:
    """Every threshold already reached at `days_left` (overdue once days_left < 0)."""
    out = []
    for th in thresholds(reminder_days_before):
        if th == -1:
            if days_left < 0:
                out.append(th)
        elif days_left <= th:
            out.append(th)
    return out


def sla_stats(rows: list[dict]) -> dict:
    """Register stats for the report: closed on time %, open overdue, median days to close."""
    closed = [r for r in rows if r["status"] in CLOSED_STATUSES and r.get("completed_at")]
    on_time = [r for r in closed if as_date(r["completed_at"]) <= as_date(effective_due(r))]
    days = sorted((as_date(r["completed_at"]) - as_date(r["received_at"])).days for r in closed)
    median = None
    if days:
        mid = len(days) // 2
        median = days[mid] if len(days) % 2 else (days[mid - 1] + days[mid]) / 2
    today = utc_today()
    return {
        "total": len(rows),
        "open": sum(1 for r in rows if r["status"] in OPEN_STATUSES),
        "overdue": sum(1 for r in rows if r["status"] in OPEN_STATUSES
                       and as_date(effective_due(r)) < today),
        "closed": len(closed),
        "closed_on_time": len(on_time),
        "on_time_pct": round(100 * len(on_time) / len(closed), 1) if closed else None,
        "median_days_to_close": median,
    }


# ── references ──────────────────────────────────────────────────────────────────────────

def next_reference(conn, table: str, tenant_id: str, prefix: str) -> str:
    """The next `PREFIX-nnnn` in this organisation. The caller inserts inside a SAVEPOINT and
    retries on IntegrityError: two concurrent creates can compute the same number."""
    tb = t(table)
    refs = conn.execute(select(tb.c.reference).where(
        tb.c.tenant_id == tenant_id, tb.c.reference.like(f"{prefix}-%"))).scalars().all()
    nums = [int(r[len(prefix) + 1:]) for r in refs if r and r[len(prefix) + 1:].isdigit()]
    return f"{prefix}-{(max(nums) + 1 if nums else 1):04d}"


def insert_with_reference(conn, table: str, tenant_id: str, prefix: str, values: dict) -> str:
    """Insert one row with the next free reference, retrying a lost race. Returns the reference."""
    tb = t(table)
    for attempt in range(5):
        ref = next_reference(conn, table, tenant_id, prefix)
        try:
            with conn.begin_nested():
                conn.execute(insert(tb).values(reference=ref, **values))
            return ref
        except IntegrityError:
            if attempt == 4:
                raise
    raise RuntimeError("unreachable")


# ── DPIA content hash ───────────────────────────────────────────────────────────────────

#: The DPIA fields a sign-off covers. Workflow bookkeeping (status, timestamps, who) is not
#: content; the decision itself is recorded alongside the hash, not inside it. The activity link
#: is left out too: deleting the activity nulls it (FK SET NULL) on a frozen DPIA.
HASHED_FIELDS = ("reference", "version", "kind", "title",
                 "project_description", "regime", "screening_result", "risk_description",
                 "inherent_risk", "measures", "residual_risk", "dpo_consulted", "dpo_advice",
                 "prior_consultation_required", "owner_person_id", "reviewer_person_id",
                 "supersedes_id", "amendment_reason")


def content_hash(dpia: dict, answers: list[dict]) -> str:
    doc = {
        "dpia": {k: dpia.get(k) for k in HASHED_FIELDS},
        "answers": sorted(({"question_key": a["question_key"], "question_text": a["question_text"],
                            "answer_choice": a.get("answer_choice"),
                            "answer_text": a.get("answer_text")} for a in answers),
                          key=lambda a: a["question_key"]),
    }
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ── notifications ───────────────────────────────────────────────────────────────────────

def recipient(conn, tenant_id: str, person_id: str | None) -> tuple[str | None, str | None]:
    """(user_id for the bell, email for the outbox). The person's own login when they have one;
    otherwise the Super Admin, because notifications.user_id is NOT NULL and a reminder nobody
    sees is worthless (certificate_expiry's rule). A person without a login still gets email."""
    ppl, users, tn = t("people"), t("users"), t("tenants")
    person = None
    if person_id:
        person = conn.execute(select(ppl.c.user_id, ppl.c.email).where(
            ppl.c.id == person_id, ppl.c.tenant_id == tenant_id)).mappings().first()
    user_id = person["user_id"] if person else None
    if not user_id:
        user_id = conn.execute(select(tn.c.super_admin_user_id).where(tn.c.id == tenant_id)).scalar()
    email = person["email"] if person else None
    if not email and user_id:
        email = conn.execute(select(users.c.email).where(users.c.id == user_id)).scalar()
    return user_id, email


def notify(conn, *, tenant_id: str, person_id: str | None, type_: str, title: str, body: str,
           entity_type: str, entity_id: str) -> str | None:
    """One in-app notification to the person (or the Super Admin fallback). Returns the user id
    notified, or None when there is nobody to notify."""
    import uuid
    user_id, _email = recipient(conn, tenant_id, person_id)
    if not user_id:
        return None
    conn.execute(insert(t("notifications")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, user_id=user_id, type=type_, title=title,
        body=body, entity_type=entity_type, entity_id=entity_id, created_at=now_iso()))
    return user_id
