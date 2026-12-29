"""The Cyber Calendar feed (1.6.0 #91): one dated list, assembled from every module that owns a
date, so the calendar never needs a table or view of its own for them.

Three layers, each a set of sources. A source is read only when the caller can view the module
that owns it, and the check happens here, per source, rather than in a view: a `tasks`-only
login must never see a rights request's title just because both land on the same day.

| layer      | source              | module          |
|------------|---------------------|-----------------|
| tasks      | task_run            | tasks           |
| tasks      | finding             | audits          |
| tasks      | treatment_action    | risks           |
| compliance | occurrence          | tasks           |
| compliance | document_review     | documents       |
| compliance | policy_review       | documents       |
| compliance | risk_review         | risks           |
| compliance | vapt_scan           | vulnerabilities |
| compliance | certificate         | certificates    |
| compliance | vendor_assessment   | third_parties   |
| compliance | training            | training        |
| compliance | audit_period        | audits          |
| other      | custom_event        | tasks           |
| other      | rights_request      | privacy         |
| other      | dpia_review         | privacy         |

Status is derived here with one rule for every actionable item, the same rule as the compliance
calendar and `v_work_queue`: open and past its date = overdue; open and within DUE_SOON_DAYS =
due; open and later = upcoming; finished = done. Dates that are not a to-do (a custom event, an
audit window, a scheduled scan) are `info`.
"""

from __future__ import annotations

import datetime as dt
from typing import Callable, Iterable

from sqlalchemy import and_, exists, func, or_, select

from api.core.database import t
from api.core.util import add_days
from api.domain import compliance_calendar as cal

LAYERS = ("tasks", "compliance", "other")
LAYER_LABELS = {"tasks": "Tasks", "compliance": "Compliance", "other": "Other"}
STATUSES = ("upcoming", "due", "overdue", "done", "info")
STATUS_LABELS = {"upcoming": "Upcoming", "due": "Due soon", "overdue": "Overdue",
                 "done": "Done", "info": "Scheduled"}
DUE_SOON_DAYS = cal.DUE_SOON_DAYS
#: The widest window one request may ask for: a year view plus its spill-over weeks.
MAX_RANGE_DAYS = 400
#: Per layer. A tenant past this in one window gets `truncated` rather than a slow page.
LAYER_CAP = 2000


def day_after(day: str) -> str:
    return add_days(day, 1)


def derive_status(is_open: bool, day: str, today: str) -> str:
    if not is_open:
        return "done"
    if day < today:
        return "overdue"
    if day <= add_days(today, DUE_SOON_DAYS):
        return "due"
    return "upcoming"


def _event(*, source: str, layer: str, kind: str, record_id: str, title: str, start: str,
           end: str | None = None, all_day: bool = True, status: str, href: str | None,
           owner_person_id: str | None = None, detail: str | None = None, **extra) -> dict:
    return {"id": f"{source}:{record_id}", "layer": layer, "source": source, "kind": kind,
            "record_id": record_id, "title": title, "start": start, "end": end or start,
            "all_day": all_day, "status": status, "href": href,
            "owner_person_id": owner_person_id, "owner": None, "detail": detail, **extra}


def _in_range(col, lo: str, hi: str):
    """`col` (an iso_ts, date or date-time) falls on a day in [lo, hi]."""
    return and_(col >= lo, col < day_after(hi))


def _ref_title(reference: str | None, title: str) -> str:
    return f"{reference} · {title}" if reference else title


# ── tasks layer ─────────────────────────────────────────────────────────────────────────

def _task_runs(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    runs, tasks = t("task_runs"), t("tasks")
    q = (select(runs.c.id, runs.c.due_at, runs.c.status, tasks.c.id.label("task_id"),
                tasks.c.title, tasks.c.assignee_person_id)
         .select_from(runs.join(tasks, (tasks.c.id == runs.c.task_id)
                                & (tasks.c.tenant_id == runs.c.tenant_id)))
         .where(runs.c.tenant_id == tid, _in_range(runs.c.due_at, lo, hi))
         .order_by(runs.c.due_at).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        day = r["due_at"][:10]
        is_open = r["status"] in ("pending", "overdue")
        out.append(_event(
            source="task_run", layer="tasks", kind="Task", record_id=r["id"], title=r["title"],
            start=day, status=derive_status(is_open, day, today),
            href=f"/tasks?task={r['task_id']}", owner_person_id=r["assignee_person_id"],
            detail="Skipped" if r["status"] == "skipped" else None, task_id=r["task_id"]))
    return out


def _findings(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    f = t("findings")
    q = (select(f.c.id, f.c.reference, f.c.title, f.c.due_at, f.c.status, f.c.owner_person_id)
         .where(f.c.tenant_id == tid, f.c.due_at.isnot(None), _in_range(f.c.due_at, lo, hi))
         .order_by(f.c.due_at).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        day = r["due_at"][:10]
        out.append(_event(
            source="finding", layer="tasks", kind="Finding / CAPA", record_id=r["id"],
            title=_ref_title(r["reference"], r["title"]), start=day,
            status=derive_status(r["status"] in ("open", "remediation"), day, today),
            href=f"/findings/view/{r['id']}", owner_person_id=r["owner_person_id"],
            detail=r["status"].replace("_", " ").capitalize()))
    return out


def _treatment_actions(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    a, risks = t("risk_treatment_actions"), t("risks")
    q = (select(a.c.id, a.c.title, a.c.due_at, a.c.status, a.c.owner_person_id, a.c.risk_id,
                risks.c.reference, risks.c.title.label("risk_title"))
         .select_from(a.join(risks, (risks.c.id == a.c.risk_id) & (risks.c.tenant_id == a.c.tenant_id)))
         .where(a.c.tenant_id == tid, a.c.due_at.isnot(None), _in_range(a.c.due_at, lo, hi))
         .order_by(a.c.due_at).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        day = r["due_at"][:10]
        out.append(_event(
            source="treatment_action", layer="tasks", kind="Risk treatment", record_id=r["id"],
            title=r["title"], start=day,
            status=derive_status(r["status"] in ("PLANNED", "IN_PROGRESS"), day, today),
            href=f"/risks/view/{r['risk_id']}", owner_person_id=r["owner_person_id"],
            detail=f"Risk: {_ref_title(r['reference'], r['risk_title'])}"))
    return out


# ── compliance layer ────────────────────────────────────────────────────────────────────

_OCC_STATUS = {"DONE": "done", "SKIPPED": "done", "OVERDUE": "overdue"}


def _occurrences(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    """Through compliance_calendar.list_occurrences, so overdue and the linked task run are
    worked out exactly as the annual calendar and its exports work them out."""
    out = []
    for year in range(int(lo[:4]), int(hi[:4]) + 1):
        for o in cal.list_occurrences(conn, tid, year, today=today):
            if not lo <= o["due_date"] <= hi:
                continue
            eff = o["effective_status"]
            status = _OCC_STATUS.get(eff) or derive_status(True, o["due_date"], today)
            out.append(_event(
                source="occurrence", layer="compliance", kind="Compliance activity",
                record_id=o["id"], title=o["title"], start=o["due_date"], status=status,
                href=f"/tasks?tab=calendar&occurrence={o['id']}",
                owner_person_id=o["owner_person_id"],
                detail=" · ".join(x for x in (o["activity_type"], o["recurrence"]) if x),
                task_run_id=o["task_run_id"], occurrence_status=o["status"]))
    return out[:cap + 1]


def _documents(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    d = t("documents")
    q = (select(d.c.id, d.c.title, d.c.document_type, d.c.next_review_at, d.c.owner_person_id)
         .where(d.c.tenant_id == tid, d.c.status == "ACTIVE", d.c.next_review_at.isnot(None),
                _in_range(d.c.next_review_at, lo, hi))
         .order_by(d.c.next_review_at).limit(cap + 1))
    return [_event(
        source="document_review", layer="compliance", kind="Document review", record_id=r["id"],
        title=r["title"], start=r["next_review_at"][:10],
        status=derive_status(True, r["next_review_at"][:10], today), href=f"/documents/{r['id']}",
        owner_person_id=r["owner_person_id"], detail=r["document_type"].capitalize())
        for r in conn.execute(q).mappings()]


def _policies(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    """The legacy policies table, minus every policy already folded into a document: those
    review dates live on the document now and would otherwise show twice."""
    p, d = t("policies"), t("documents")
    folded = exists().where(d.c.tenant_id == p.c.tenant_id, d.c.legacy_policy_id == p.c.id)
    q = (select(p.c.id, p.c.title, p.c.next_review_at)
         .where(p.c.tenant_id == tid, p.c.status == "active", p.c.next_review_at.isnot(None),
                _in_range(p.c.next_review_at, lo, hi), ~folded)
         .order_by(p.c.next_review_at).limit(cap + 1))
    return [_event(
        source="policy_review", layer="compliance", kind="Policy review", record_id=r["id"],
        title=r["title"], start=r["next_review_at"][:10],
        status=derive_status(True, r["next_review_at"][:10], today),
        href="/documents?type=POLICY") for r in conn.execute(q).mappings()]


def _risk_reviews(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    r_ = t("risks")
    q = (select(r_.c.id, r_.c.reference, r_.c.title, r_.c.next_review_at, r_.c.owner_person_id)
         .where(r_.c.tenant_id == tid, r_.c.status == "OPEN", r_.c.next_review_at.isnot(None),
                _in_range(r_.c.next_review_at, lo, hi))
         .order_by(r_.c.next_review_at).limit(cap + 1))
    return [_event(
        source="risk_review", layer="compliance", kind="Risk review", record_id=r["id"],
        title=_ref_title(r["reference"], r["title"]), start=r["next_review_at"][:10],
        status=derive_status(True, r["next_review_at"][:10], today),
        href=f"/risks/view/{r['id']}", owner_person_id=r["owner_person_id"])
        for r in conn.execute(q).mappings()]


def _vapt_scans(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    s = t("vuln_scan_schedules")
    q = (select(s.c.id, s.c.name, s.c.profile, s.c.frequency, s.c.next_run_at)
         .where(s.c.tenant_id == tid, s.c.enabled.is_(True), _in_range(s.c.next_run_at, lo, hi))
         .order_by(s.c.next_run_at).limit(cap + 1))
    return [_event(
        source="vapt_scan", layer="compliance", kind="Scheduled VAPT scan", record_id=r["id"],
        title=r["name"], start=r["next_run_at"][:10], status="info",
        href="/vulnerabilities?tab=scans",
        detail=f"{r['profile'].replace('_', ' ').title()} · {r['frequency'].capitalize()}")
        for r in conn.execute(q).mappings()]


def _certificates(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    c = t("certificates_licenses")
    q = (select(c.c.id, c.c.name, c.c.kind, c.c.expiry_date, c.c.lifecycle_status,
                c.c.renewal_owner_person_id)
         .where(c.c.tenant_id == tid, c.c.expiry_date.isnot(None), _in_range(c.c.expiry_date, lo, hi))
         .order_by(c.c.expiry_date).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        day = r["expiry_date"][:10]
        out.append(_event(
            source="certificate", layer="compliance", kind="Certificate / licence expiry",
            record_id=r["id"], title=r["name"], start=day,
            status=derive_status(r["lifecycle_status"] == "ACTIVE", day, today),
            href=f"/certificates/view/{r['id']}", owner_person_id=r["renewal_owner_person_id"],
            detail=r["lifecycle_status"].capitalize() if r["lifecycle_status"] != "ACTIVE"
            else r["kind"].replace("_", " ").capitalize()))
    return out


def _vendor_assessments(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    """An expiry is a to-do only for a vendor's latest assessment that is still active; an
    older one that a reassessment replaced is shown as done."""
    a, tp = t("third_party_assessments"), t("third_parties")
    newer = a.alias("newer")
    superseded = exists().where(newer.c.tenant_id == a.c.tenant_id,
                                newer.c.third_party_id == a.c.third_party_id,
                                newer.c.expires_at > a.c.expires_at)
    q = (select(a.c.id, a.c.expires_at, a.c.outcome, tp.c.id.label("tp_id"), tp.c.name,
                tp.c.status.label("tp_status"), superseded.label("superseded"))
         .select_from(a.join(tp, (tp.c.id == a.c.third_party_id) & (tp.c.tenant_id == a.c.tenant_id)))
         .where(a.c.tenant_id == tid, a.c.expires_at.isnot(None), _in_range(a.c.expires_at, lo, hi))
         .order_by(a.c.expires_at).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        day = r["expires_at"][:10]
        is_open = not r["superseded"] and r["tp_status"] != "TERMINATED"
        out.append(_event(
            source="vendor_assessment", layer="compliance", kind="Vendor assessment expiry",
            record_id=r["id"], title=r["name"], start=day,
            status=derive_status(is_open, day, today), href=f"/third-parties/view/{r['tp_id']}",
            detail="Superseded by a newer assessment" if r["superseded"]
            else (r["outcome"] or "").replace("_", " ").capitalize() or None))
    return out


def _training(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    """One item per training and due day, not one per person: a 300-person awareness course is
    one line on the calendar, with its counts."""
    ta, tr = t("training_assignments"), t("trainings")
    day = func.substr(ta.c.due_at, 1, 10)
    open_ = func.count().filter(ta.c.status.in_(("ASSIGNED", "OVERDUE")))
    done = func.count().filter(ta.c.status == "COMPLETED")
    q = (select(tr.c.id, tr.c.title, tr.c.owner_person_id, day.label("day"),
                func.count().label("total"), open_.label("open"), done.label("done"))
         .select_from(ta.join(tr, (tr.c.id == ta.c.training_id) & (tr.c.tenant_id == ta.c.tenant_id)))
         .where(ta.c.tenant_id == tid, ta.c.due_at.isnot(None), _in_range(ta.c.due_at, lo, hi))
         .group_by(tr.c.id, tr.c.title, tr.c.owner_person_id, day)
         .order_by(day).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        people = "person" if r["total"] == 1 else "people"
        out.append(_event(
            source="training", layer="compliance", kind="Training due",
            record_id=f"{r['id']}:{r['day']}", title=r["title"], start=r["day"],
            status=derive_status(r["open"] > 0, r["day"], today), href="/training",
            owner_person_id=r["owner_person_id"],
            detail=f"{r['total']} {people} · {r['done']} completed · {r['open']} open"))
    return out


def _audit_periods(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    """An audit's period as two milestones (opens, closes), not a bar across every day of a
    year-long window, which would bury everything else in the month."""
    a = t("assessments")
    q = (select(a.c.id, a.c.title, a.c.bank_name, a.c.status, a.c.period_start, a.c.period_end)
         .where(a.c.tenant_id == tid,
                or_(and_(a.c.period_start.isnot(None), _in_range(a.c.period_start, lo, hi)),
                    and_(a.c.period_end.isnot(None), _in_range(a.c.period_end, lo, hi))))
         .order_by(a.c.period_start).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        status = "done" if r["status"] == "closed" else "info"
        for col, label in (("period_start", "Audit period opens"), ("period_end", "Audit period closes")):
            day = (r[col] or "")[:10]
            if day and lo <= day <= hi:
                out.append(_event(
                    source="audit_period", layer="compliance", kind=label,
                    record_id=f"{r['id']}:{col[7:]}", title=r["title"], start=day, status=status,
                    href=f"/audits/{r['id']}", detail=r["bank_name"]))
    return out


# ── other layer ─────────────────────────────────────────────────────────────────────────

def custom_event_out(r) -> dict:
    return _event(
        source="custom_event", layer="other", kind=r["category"], record_id=r["id"],
        title=r["title"], start=r["starts_on"], end=r["ends_on"], all_day=r["all_day"],
        status="info", href=f"/tasks?tab=calendar&event={r['id']}",
        owner_person_id=r["owner_person_id"], detail=r["description"], category=r["category"])


def _custom_events(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    e = t("calendar_events")
    q = (select(e).where(e.c.tenant_id == tid, e.c.starts_on < day_after(hi), e.c.ends_on >= lo)
         .order_by(e.c.starts_on, e.c.id).limit(cap + 1))
    return [custom_event_out(r) for r in conn.execute(q).mappings()]


def _rights_requests(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    """Reference and request type only, never the requester's name: the title is what lands in
    an ICS feed and on a shared screen."""
    rr = t("rights_requests")
    due = func.coalesce(rr.c.extended_due_at, rr.c.due_at)
    q = (select(rr.c.id, rr.c.reference, rr.c.request_type, rr.c.status, rr.c.assignee_person_id,
                rr.c.extended_due_at, due.label("due"))
         .where(rr.c.tenant_id == tid, _in_range(due, lo, hi))
         .order_by(due).limit(cap + 1))
    out = []
    for r in conn.execute(q).mappings():
        day = r["due"][:10]
        out.append(_event(
            source="rights_request", layer="other", kind="Rights request due", record_id=r["id"],
            title=_ref_title(r["reference"], r["request_type"]), start=day,
            status=derive_status(r["status"] in ("OPEN", "IN_PROGRESS", "EXTENDED"), day, today),
            href=f"/data/requests/view/{r['id']}", owner_person_id=r["assignee_person_id"],
            detail="Extended deadline" if r["extended_due_at"] else None))
    return out


def _dpia_reviews(conn, tid: str, lo: str, hi: str, today: str, cap: int) -> list[dict]:
    d = t("dpias")
    q = (select(d.c.id, d.c.reference, d.c.title, d.c.kind, d.c.next_review_at, d.c.owner_person_id)
         .where(d.c.tenant_id == tid, d.c.status == "APPROVED", d.c.next_review_at.isnot(None),
                _in_range(d.c.next_review_at, lo, hi))
         .order_by(d.c.next_review_at).limit(cap + 1))
    return [_event(
        source="dpia_review", layer="other", kind=f"{r['kind']} review", record_id=r["id"],
        title=_ref_title(r["reference"], r["title"]), start=r["next_review_at"][:10],
        status=derive_status(True, r["next_review_at"][:10], today),
        href=f"/data/dpias/{r['id']}", owner_person_id=r["owner_person_id"])
        for r in conn.execute(q).mappings()]


Source = Callable[[object, str, str, str, str, int], list[dict]]

#: (layer, source key, module whose view permission gates it, reader), in display order.
SOURCES: tuple[tuple[str, str, str, Source], ...] = (
    ("tasks", "task_run", "tasks", _task_runs),
    ("tasks", "finding", "audits", _findings),
    ("tasks", "treatment_action", "risks", _treatment_actions),
    ("compliance", "occurrence", "tasks", _occurrences),
    ("compliance", "document_review", "documents", _documents),
    ("compliance", "policy_review", "documents", _policies),
    ("compliance", "risk_review", "risks", _risk_reviews),
    ("compliance", "vapt_scan", "vulnerabilities", _vapt_scans),
    ("compliance", "certificate", "certificates", _certificates),
    ("compliance", "vendor_assessment", "third_parties", _vendor_assessments),
    ("compliance", "training", "training", _training),
    ("compliance", "audit_period", "audits", _audit_periods),
    ("other", "custom_event", "tasks", _custom_events),
    ("other", "rights_request", "privacy", _rights_requests),
    ("other", "dpia_review", "privacy", _dpia_reviews),
)


def visible_sources(perms: set[tuple[str, str]], layers: Iterable[str]) -> list[tuple[str, str, Source]]:
    wanted = set(layers)
    return [(layer, key, fn) for layer, key, module, fn in SOURCES
            if layer in wanted and (module, "view") in perms]


def _owner_names(conn, tid: str, events: list[dict]) -> None:
    ids = {e["owner_person_id"] for e in events if e["owner_person_id"]}
    if not ids:
        return
    ppl = t("people")
    names = dict(conn.execute(select(ppl.c.id, ppl.c.full_name).where(
        ppl.c.tenant_id == tid, ppl.c.id.in_(ids))).all())
    for e in events:
        e["owner"] = names.get(e["owner_person_id"])


def feed(conn, tid: str, perms: set[tuple[str, str]], lo: str, hi: str, today: str, *,
         layers: Iterable[str] = LAYERS, statuses: Iterable[str] | None = None,
         cap: int = LAYER_CAP) -> dict:
    """Every visible item dated in [lo, hi] (inclusive days), oldest first."""
    sources = visible_sources(perms, layers)
    by_layer: dict[str, list[dict]] = {layer: [] for layer in LAYERS if layer in set(layers)}
    for layer, _key, fn in sources:
        by_layer[layer].extend(fn(conn, tid, lo, hi, today, cap))

    # A compliance occurrence and the task run it is linked to are one obligation, not two:
    # with both layers on, the occurrence (which carries the evidence) stands for both.
    linked = {e["task_run_id"] for e in by_layer.get("compliance", []) if e.get("task_run_id")}
    if linked and "tasks" in by_layer:
        by_layer["tasks"] = [e for e in by_layer["tasks"]
                             if not (e["source"] == "task_run" and e["record_id"] in linked)]

    wanted = set(statuses) if statuses else None
    events, counts, truncated = [], {}, {}
    order = {layer: i for i, layer in enumerate(LAYERS)}
    for layer, rows in by_layer.items():
        if wanted is not None:
            rows = [e for e in rows if e["status"] in wanted]
        rows.sort(key=lambda e: (e["start"], (e["title"] or "").lower(), e["id"]))
        truncated[layer] = len(rows) > cap
        rows = rows[:cap]
        counts[layer] = len(rows)
        events.extend(rows)
    events.sort(key=lambda e: (e["start"][:10], order[e["layer"]], e["start"],
                               (e["title"] or "").lower(), e["id"]))
    _owner_names(conn, tid, events)
    return {"from": lo, "to": hi, "today": today, "layers": list(by_layer),
            "sources": [key for _layer, key, _fn in sources], "events": events,
            "counts": counts, "truncated": truncated}


# ── ICS ─────────────────────────────────────────────────────────────────────────────────

ICS_PRODID = "-//AuditRail//Cyber Calendar//EN"


def _ics_date(day: str) -> str:
    return day[:10].replace("-", "")


def _ics_datetime(value: str) -> str:
    # Floating local time (no TZID, no Z): the appliance has one time zone and the event was
    # entered in it, so a calendar app shows it at the hour it was typed.
    return value[:10].replace("-", "") + "T" + value[11:16].replace(":", "") + "00"


def build_ics(events: list[dict], *, base_url: str, stamp: str, calendar_name: str) -> str:
    stamp = stamp.replace("-", "").replace(":", "")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", f"PRODID:{ICS_PRODID}", "CALSCALE:GREGORIAN",
             "METHOD:PUBLISH", f"X-WR-CALNAME:{cal.ics_escape(calendar_name)}"]
    for e in events:
        if e["all_day"]:
            start = f"DTSTART;VALUE=DATE:{_ics_date(e['start'])}"
            end = f"DTEND;VALUE=DATE:{_ics_date(day_after(e['end'][:10]))}"
        else:
            start = f"DTSTART:{_ics_datetime(e['start'])}"
            end = f"DTEND:{_ics_datetime(e['end'])}"
        description = "\n".join(x for x in (
            f"{e['kind']} · {LAYER_LABELS[e['layer']]}",
            f"Status: {STATUS_LABELS[e['status']]}",
            f"Owner: {e['owner']}" if e["owner"] else None,
            e["detail"],
        ) if x)
        lines += ["BEGIN:VEVENT", f"UID:{e['source']}-{e['record_id'].replace(':', '-')}@auditrail",
                  f"DTSTAMP:{stamp}", start, end,
                  f"SUMMARY:{cal.ics_escape(e['title'])}",
                  f"DESCRIPTION:{cal.ics_escape(description)}",
                  f"CATEGORIES:{cal.ics_escape(LAYER_LABELS[e['layer']])}"]
        if e["href"]:
            lines.append(f"URL:{base_url.rstrip('/')}{e['href']}")
        lines += ["TRANSP:TRANSPARENT", "END:VEVENT"]
    lines.append("END:VCALENDAR")
    return "".join(cal.fold_line(line) + "\r\n" for line in lines)


def range_days(lo: str, hi: str) -> int:
    return (dt.date.fromisoformat(hi) - dt.date.fromisoformat(lo)).days + 1
