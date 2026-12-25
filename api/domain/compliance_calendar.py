"""Annual cybersecurity calendar (1.4.0 #67).

An *activity* is the plan ("quarterly VAPT, owned by the CISO"); its *occurrences* are the
dated instances in one calendar year. Occurrences are materialised rather than computed on the
fly because each one carries its own status, notes, evidence and reminder marks. A year is
materialised by `ensure_year()`; the invariant is that in every year a tenant has materialised,
every ACTIVE activity has all of its occurrences. Creating or editing an activity therefore
fills every materialised year, not just the one on screen.

Overdue is derived, never stored, with the same rule as `v_work_queue`: a PLANNED or
IN_PROGRESS occurrence whose due date has passed.

The ICS and CSV builders are pure functions over the rows `list_occurrences()` returns, so the
exports always agree with the screen.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import uuid

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core.database import t
from api.core.util import now_iso, today_iso
from api.domain.tasks_engine import next_occurrence

FREQUENCIES = ("DAILY", "WEEKLY", "MONTHLY", "QUARTERLY", "YEARLY")
OCCURRENCE_STATUSES = ("PLANNED", "IN_PROGRESS", "DONE", "SKIPPED")
#: What the status filter accepts. OVERDUE is derived, so the five values partition every year.
STATUS_FILTERS = ("planned", "in_progress", "done", "skipped", "overdue")
OPEN_STATUSES = ("PLANNED", "IN_PROGRESS")
FINAL_STATUSES = ("DONE", "SKIPPED")
STATUS_LABELS = {"PLANNED": "Planned", "IN_PROGRESS": "In progress", "DONE": "Done",
                 "SKIPPED": "Skipped", "OVERDUE": "Overdue"}
SCOPES = ("future", "all")

#: How far ahead of its due date an owner hears about an occurrence.
DUE_SOON_DAYS = 7

_UNIT = {"DAILY": ("day", "days"), "WEEKLY": ("week", "weeks"), "MONTHLY": ("month", "months"),
         "QUARTERLY": ("quarter", "quarters"), "YEARLY": ("year", "years")}
_PRESETS = {("MONTHLY", 1): "Monthly", ("QUARTERLY", 1): "Quarterly",
            ("MONTHLY", 6): "Half-yearly", ("YEARLY", 1): "Yearly"}


def _uid() -> str:
    return str(uuid.uuid4())


def _day(v: str | None) -> str | None:
    return v[:10] if v else None


def recurrence_label(frequency: str | None, interval_count: int | None) -> str:
    if not frequency or not interval_count:
        return "One-off"
    if (frequency, interval_count) in _PRESETS:
        return _PRESETS[(frequency, interval_count)]
    one, many = _UNIT[frequency]
    return f"Every {one}" if interval_count == 1 else f"Every {interval_count} {many}"


def effective_status(status: str, due_date: str, today: str) -> str:
    if status in OPEN_STATUSES and due_date[:10] < today:
        return "OVERDUE"
    return status


# ── expansion ───────────────────────────────────────────────────────────────────────────

def _step(frequency: str, interval_count: int) -> tuple[str, int]:
    """("days", n) or ("months", n) for one step of the series."""
    if frequency == "DAILY":
        return "days", interval_count
    if frequency == "WEEKLY":
        return "days", interval_count * 7
    mult = {"MONTHLY": 1, "QUARTERLY": 3, "YEARLY": 12}[frequency]
    return "months", interval_count * mult


def series_dates(activity: dict, year: int) -> list[str]:
    """Every due date of `activity` that falls in `year`, oldest first.

    The k-th date is computed from the start date in one jump (`k * interval`), never by
    chaining from the previous date. Chaining drifts: a 31 Jan monthly series would clamp to
    28 Feb and stay on the 28th forever, and a 29 Feb yearly series would never return to the
    29th. Jumping from the anchor lets `add_months` clamp each date on its own, so 29 Feb falls
    back to 28 Feb in a common year and comes back in the next leap year, the same rule as
    `tasks_engine._same_day_in_year`.
    """
    start = _day(activity["start_date"])
    end = _day(activity.get("end_date"))
    first, last = f"{year:04d}-01-01", f"{year:04d}-12-31"
    if end and end < last:
        last = end
    if start > last:
        return []
    freq, interval = activity.get("frequency"), activity.get("interval_count")
    if not freq or not interval:
        return [start] if first <= start <= last else []

    unit, n = _step(freq, interval)
    anchor = dt.date.fromisoformat(start)
    k = 0
    if start < first:
        # Skip straight to just before the year instead of walking a daily series from 2015.
        target = dt.date.fromisoformat(first)
        if unit == "days":
            k = max(0, (target - anchor).days // n - 1)
        else:
            months = (target.year - anchor.year) * 12 + (target.month - anchor.month)
            k = max(0, months // n - 1)
    out = []
    while True:
        d = start if k == 0 else next_occurrence(start, frequency=freq, interval_count=interval * k,
                                                 cadence_months=None)
        if d > last:
            return out
        if d >= first:
            out.append(d)
        k += 1


def materialised_years(conn, tenant_id: str) -> set[int]:
    occ = t("calendar_occurrences")
    return {int(y) for y in conn.execute(
        select(func.substr(occ.c.due_date, 1, 4)).where(occ.c.tenant_id == tenant_id)
        .distinct()).scalars()}


def years_for_activity(conn, tenant_id: str, activity: dict, today: str | None = None) -> list[int]:
    """The years `activity` must be present in: its start year and the following year, the
    current year, and every year the tenant has already materialised — never before it starts
    or after it ends."""
    today = today or today_iso()
    start_y = int(activity["start_date"][:4])
    end_y = int(activity["end_date"][:4]) if activity.get("end_date") else None
    years = materialised_years(conn, tenant_id) | {start_y, start_y + 1, int(today[:4])}
    return sorted(y for y in years if y >= start_y and (end_y is None or y <= end_y))


def _insert_dates(conn, tenant_id: str, activity: dict, dates: list[str]) -> int:
    """Insert the dates that are not already taken, and not ones an occurrence was moved off."""
    if not dates:
        return 0
    occ = t("calendar_occurrences")
    taken = set()
    for r in conn.execute(select(occ.c.due_date, occ.c.rescheduled_from).where(
            occ.c.activity_id == activity["id"], occ.c.tenant_id == tenant_id)).mappings():
        taken.add(r["due_date"][:10])
        if r["rescheduled_from"]:
            taken.add(r["rescheduled_from"][:10])
    rows = [{"id": _uid(), "tenant_id": tenant_id, "activity_id": activity["id"], "due_date": d,
             "status": "PLANNED", "created_at": now_iso(), "updated_at": now_iso()}
            for d in dates if d not in taken]
    if not rows:
        return 0
    # The UNIQUE (activity_id, due_date) still decides a race with a concurrent writer.
    created = conn.execute(
        pg_insert(occ).on_conflict_do_nothing(index_elements=["activity_id", "due_date"])
        .returning(occ.c.id), rows).all()
    return len(created)


def ensure_activity(conn, tenant_id: str, activity: dict, years: list[int],
                    from_date: str | None = None) -> int:
    """Materialise `activity` in `years`. With `from_date`, only dates on or after it."""
    if activity.get("status", "ACTIVE") != "ACTIVE":
        return 0
    dates = [d for y in years for d in series_dates(activity, y)
             if from_date is None or d >= from_date]
    return _insert_dates(conn, tenant_id, activity, dates)


def ensure_year(conn, tenant_id: str, year: int, *, exclude: str | None = None) -> int:
    """Materialise every ACTIVE activity of the tenant in `year`. Idempotent; returns how many
    occurrences were created."""
    acts = t("calendar_activities")
    conds = [acts.c.tenant_id == tenant_id, acts.c.status == "ACTIVE"]
    if exclude:
        conds.append(acts.c.id != exclude)
    created = 0
    for a in conn.execute(select(acts).where(*conds)).mappings():
        created += ensure_activity(conn, tenant_id, dict(a), [year])
    return created


def materialise(conn, tenant_id: str, activity: dict, *, from_date: str | None = None,
                today: str | None = None) -> int:
    """Put a new or edited activity into every year it belongs in. A year this brings into
    being for the tenant (an activity starting in 2030, say) is filled with every other
    activity too, so a materialised year is never half-populated."""
    known = materialised_years(conn, tenant_id)
    years = years_for_activity(conn, tenant_id, activity, today)
    created = ensure_activity(conn, tenant_id, activity, years, from_date=from_date)
    for y in years:
        if y not in known:
            created += ensure_year(conn, tenant_id, y, exclude=activity["id"])
    return created


def regenerate(conn, tenant_id: str, activity: dict, scope: str,
               today: str | None = None) -> dict:
    """Rebuild an activity's occurrences after its recurrence (or status) changed.

    DONE and SKIPPED occurrences are records of what happened and are never touched. Open
    ones (PLANNED, IN_PROGRESS) are dropped and regenerated from the new series: with
    scope='future' only those due today or later, with scope='all' every one, overdue
    included. `activity` is the row as it is AFTER the edit.
    """
    if scope not in SCOPES:
        raise ValueError(f"scope must be one of {SCOPES}")
    today = today or today_iso()
    occ = t("calendar_occurrences")
    conds = [occ.c.activity_id == activity["id"], occ.c.tenant_id == tenant_id,
             occ.c.status.in_(OPEN_STATUSES)]
    if scope == "future":
        conds.append(occ.c.due_date >= today)
    deleted = conn.execute(delete(occ).where(*conds)).rowcount or 0
    created = materialise(conn, tenant_id, activity, today=today,
                          from_date=today if scope == "future" else None)
    return {"removed": deleted, "created": created}


# ── reading ─────────────────────────────────────────────────────────────────────────────

def _year_bounds(year: int) -> tuple[str, str]:
    return f"{year:04d}-01-01", f"{year + 1:04d}-01-01"


def status_condition(occ, status: str, today: str):
    """The SQL for one status filter value, matching `effective_status`."""
    if status == "overdue":
        return and_(occ.c.status.in_(OPEN_STATUSES), occ.c.due_date < today)
    stored = status.upper()
    if stored in OPEN_STATUSES:
        return and_(occ.c.status == stored, occ.c.due_date >= today)
    return occ.c.status == stored


def activity_filters(acts, f: dict) -> list:
    conds = []
    if f.get("activity_type"):
        conds.append(acts.c.activity_type == f["activity_type"])
    if f.get("department"):
        conds.append(acts.c.department == f["department"])
    if f.get("owner_person_id"):
        conds.append(acts.c.owner_person_id == f["owner_person_id"])
    return conds


def _run_status(status: str, due_at: str, today: str) -> str:
    """A task run's status in the calendar's vocabulary."""
    if status == "done":
        return "DONE"
    if status == "skipped":
        return "SKIPPED"
    if status == "overdue" or due_at[:10] < today:
        return "OVERDUE"
    return "PLANNED"


def list_occurrences(conn, tenant_id: str, year: int | None, f: dict | None = None, *,
                     include_tasks: bool = False, today: str | None = None) -> list[dict]:
    """One year's occurrences (every year with `year=None`), filtered, oldest first. `f` takes
    activity_type, department, owner_person_id, status (one of STATUS_FILTERS), activity_id and
    occurrence_id. With `include_tasks` and a year, that year's task runs are added as
    read-only rows; they have no type or department, so either filter leaves them out."""
    f = f or {}
    today = today or today_iso()
    occ, acts, ppl = t("calendar_occurrences"), t("calendar_activities"), t("people")
    ev, tasks = t("evidence"), t("tasks")
    conds = [occ.c.tenant_id == tenant_id, *activity_filters(acts, f)]
    if year is not None:
        lo, hi = _year_bounds(year)
        conds += [occ.c.due_date >= lo, occ.c.due_date < hi]
    if f.get("activity_id"):
        conds.append(occ.c.activity_id == f["activity_id"])
    if f.get("occurrence_id"):
        conds.append(occ.c.id == f["occurrence_id"])
    if f.get("status"):
        conds.append(status_condition(occ, f["status"], today))
    q = (select(occ, acts.c.title, acts.c.activity_type, acts.c.department,
                acts.c.owner_person_id, acts.c.frequency, acts.c.interval_count,
                acts.c.task_id, acts.c.control_id, acts.c.status.label("activity_status"),
                ppl.c.full_name.label("owner_name"), ev.c.title.label("evidence_title"),
                tasks.c.title.label("task_title"))
         .select_from(occ.join(acts, (acts.c.id == occ.c.activity_id)
                               & (acts.c.tenant_id == occ.c.tenant_id))
                      .outerjoin(ppl, ppl.c.id == acts.c.owner_person_id)
                      .outerjoin(ev, ev.c.id == occ.c.evidence_id)
                      .outerjoin(tasks, tasks.c.id == acts.c.task_id))
         .where(*conds))
    out = []
    for r in conn.execute(q).mappings():
        out.append({
            "id": r["id"], "kind": "activity", "activity_id": r["activity_id"],
            "title": r["title"], "activity_type": r["activity_type"],
            "department": r["department"], "owner_person_id": r["owner_person_id"],
            "owner_name": r["owner_name"], "due_date": r["due_date"][:10],
            "rescheduled_from": _day(r["rescheduled_from"]),
            "status": r["status"], "effective_status": effective_status(r["status"], r["due_date"], today),
            "frequency": r["frequency"], "interval_count": r["interval_count"],
            "recurrence": recurrence_label(r["frequency"], r["interval_count"]),
            "notes": r["notes"], "completed_at": r["completed_at"],
            "evidence_id": r["evidence_id"], "evidence_title": r["evidence_title"],
            "task_id": r["task_id"], "task_title": r["task_title"],
            "task_run_id": r["task_run_id"], "task_run_status": None,
            "control_id": r["control_id"], "activity_status": r["activity_status"],
            "read_only": False,
        })
    _attach_task_runs(conn, tenant_id, out)
    if include_tasks and year is not None and not f.get("activity_type") \
            and not f.get("department") and not f.get("activity_id") \
            and not f.get("occurrence_id"):
        out.extend(_task_run_rows(conn, tenant_id, year, f, today))
    out.sort(key=lambda r: (r["due_date"], r["read_only"], (r["title"] or "").lower(), r["id"]))
    return out


def _attach_task_runs(conn, tenant_id: str, rows: list[dict]) -> None:
    """Each occurrence's task run: the one it is pinned to, else the linked task's run due on
    the same day. Matching by day means a task that rolls forward lines up with the calendar
    without anyone having to link each new run by hand."""
    task_ids = {r["task_id"] for r in rows if r["task_id"]}
    pinned = {r["task_run_id"] for r in rows if r["task_run_id"]}
    if not task_ids and not pinned:
        return
    runs = t("task_runs")
    days = sorted({r["due_date"] for r in rows if r["task_id"]})
    clauses = []
    if task_ids:
        clauses.append(and_(runs.c.task_id.in_(task_ids), runs.c.due_at >= days[0],
                            runs.c.due_at < (dt.date.fromisoformat(days[-1])
                                             + dt.timedelta(days=1)).isoformat()))
    if pinned:
        clauses.append(runs.c.id.in_(pinned))
    found = conn.execute(select(runs.c.id, runs.c.task_id, runs.c.due_at, runs.c.status).where(
        runs.c.tenant_id == tenant_id, or_(*clauses))).mappings().all()
    by_id = {r["id"]: r for r in found}
    by_day = {(r["task_id"], r["due_at"][:10]): r for r in found}
    for row in rows:
        run = by_id.get(row["task_run_id"]) if row["task_run_id"] else \
            by_day.get((row["task_id"], row["due_date"]))
        if run is not None:
            row["task_run_id"], row["task_run_status"] = run["id"], run["status"]


def _task_run_rows(conn, tenant_id: str, year: int, f: dict, today: str) -> list[dict]:
    runs, tasks, ppl = t("task_runs"), t("tasks"), t("people")
    lo, hi = _year_bounds(year)
    conds = [tasks.c.tenant_id == tenant_id, runs.c.due_at >= lo, runs.c.due_at < hi]
    if f.get("owner_person_id"):
        conds.append(tasks.c.assignee_person_id == f["owner_person_id"])
    q = (select(runs.c.id, runs.c.task_id, runs.c.due_at, runs.c.status, runs.c.notes,
                runs.c.completed_at, runs.c.evidence_id, tasks.c.title, tasks.c.frequency,
                tasks.c.interval_count, tasks.c.cadence_months, tasks.c.assignee_person_id,
                tasks.c.control_id, ppl.c.full_name.label("owner_name"))
         .select_from(runs.join(tasks, tasks.c.id == runs.c.task_id)
                      .outerjoin(ppl, ppl.c.id == tasks.c.assignee_person_id))
         .where(*conds))
    out = []
    for r in conn.execute(q).mappings():
        status = _run_status(r["status"], r["due_at"], today)
        if f.get("status") and status != f["status"].upper():
            continue
        recurrence = (f"Every {r['cadence_months']} months" if r["cadence_months"]
                      else recurrence_label(r["frequency"], r["interval_count"]))
        out.append({
            "id": r["id"], "kind": "task_run", "activity_id": None, "title": r["title"],
            "activity_type": None, "department": None,
            "owner_person_id": r["assignee_person_id"], "owner_name": r["owner_name"],
            "due_date": r["due_at"][:10], "rescheduled_from": None,
            "status": status, "effective_status": status,
            "frequency": r["frequency"], "interval_count": r["interval_count"],
            "recurrence": recurrence, "notes": r["notes"], "completed_at": r["completed_at"],
            "evidence_id": r["evidence_id"], "evidence_title": None,
            "task_id": r["task_id"], "task_title": r["title"],
            "task_run_id": r["id"], "task_run_status": r["status"],
            "control_id": r["control_id"], "activity_status": None, "read_only": True,
        })
    return out


def available_years(conn, tenant_id: str, today: str | None = None) -> list[int]:
    """For the year picker: every materialised year, plus this year and the next."""
    this_year = int((today or today_iso())[:4])
    return sorted(materialised_years(conn, tenant_id) | {this_year, this_year + 1})


# ── exports ─────────────────────────────────────────────────────────────────────────────

CSV_COLUMNS = ["Due date", "Activity", "Type", "Department", "Owner", "Recurrence", "Status",
               "Linked task", "Completed at", "Notes"]

#: A spreadsheet runs a cell starting with one of these as a formula (CSV injection).
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def build_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for r in rows:
        w.writerow([_csv_cell(v) for v in (
            r["due_date"], r["title"], r["activity_type"] or ("Task" if r["read_only"] else ""),
            r["department"], r["owner_name"], r["recurrence"],
            STATUS_LABELS[r["effective_status"]], r["task_title"],
            _day(r["completed_at"]), r["notes"])])
    return buf.getvalue()


ICS_PRODID = "-//AuditRail//Compliance Calendar//EN"


def ics_escape(value: str | None) -> str:
    """RFC 5545 §3.3.11 TEXT: backslash first, so the escapes it adds are not doubled."""
    v = (value or "").replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,")
    return v.replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n")


def fold_line(line: str) -> str:
    """RFC 5545 §3.1: no line longer than 75 octets; continuations start with one space.

    Counted in UTF-8 octets, not characters, and never inside a multi-byte character, or a
    Devanagari title would be cut into invalid UTF-8.
    """
    out, cur, limit = [], b"", 75
    for ch in line:
        b = ch.encode("utf-8")
        if len(cur) + len(b) > limit:
            out.append(cur.decode("utf-8"))
            cur, limit = b"", 74          # the leading space counts toward the 75
        cur += b
    out.append(cur.decode("utf-8"))
    return "\r\n ".join(out)


def _ics_date(day: str) -> str:
    return day.replace("-", "")


def build_ics(rows: list[dict], *, calendar_name: str, stamp: str | None = None) -> str:
    """One VEVENT per occurrence, never an RRULE: each occurrence's own status and reschedule
    survive the export, which a rule over the series could not carry."""
    stamp = (stamp or now_iso()).replace("-", "").replace(":", "")
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", f"PRODID:{ICS_PRODID}", "CALSCALE:GREGORIAN",
             "METHOD:PUBLISH", f"X-WR-CALNAME:{ics_escape(calendar_name)}"]
    for r in rows:
        end = (dt.date.fromisoformat(r["due_date"]) + dt.timedelta(days=1)).isoformat()
        description = "\n".join([
            f"Type: {r['activity_type'] or ('Task' if r['read_only'] else '—')}",
            f"Department: {r['department'] or '—'}",
            f"Owner: {r['owner_name'] or '—'}",
            f"Status: {STATUS_LABELS[r['effective_status']]}",
            f"Recurrence: {r['recurrence']}",
        ])
        lines += ["BEGIN:VEVENT", f"UID:{r['id']}@auditrail", f"DTSTAMP:{stamp}",
                  f"DTSTART;VALUE=DATE:{_ics_date(r['due_date'])}",
                  f"DTEND;VALUE=DATE:{_ics_date(end)}",
                  f"SUMMARY:{ics_escape(r['title'])}",
                  f"DESCRIPTION:{ics_escape(description)}",
                  "TRANSP:TRANSPARENT", "END:VEVENT"]
    lines.append("END:VCALENDAR")
    return "".join(fold_line(line) + "\r\n" for line in lines)
