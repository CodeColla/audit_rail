"""Annual cybersecurity calendar, inside Tasks (1.4.0 #67).

Its own prefix, `/compliance-calendar`, so nothing here can be captured by `/tasks/{task_id}`.
Permissions are the existing `tasks` module: view reads and exports, add creates, edit changes
activities and occurrences, delete removes a series. Uploading evidence while completing an
occurrence also needs `evidence.add`, the same gate as the task backfill.
"""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import delete as sqldelete, insert, select, update

from api.core import activity, storage
from api.core.auth import Principal
from api.core.config import settings
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import MODULE_LABELS, load_permissions, require
from api.core.util import IsoDate, StrictModel, now_iso, today_iso
from api.domain import calendar_reports
from api.domain import compliance_calendar as cal
from api.rendering.filenames import attachment

router = APIRouter(prefix="/compliance-calendar", tags=["compliance-calendar"])

#: Fields whose change moves the schedule, so the occurrences must be regenerated.
_SCHEDULE_FIELDS = ("start_date", "end_date", "frequency", "interval_count", "status")
_STATUS_PATTERN = "^(planned|in_progress|done|skipped|overdue|)$"


# ── helpers ─────────────────────────────────────────────────────────────────────────────

def _norm(vals: dict) -> dict:
    """Empty/whitespace strings -> None, so a cleared form field ends up NULL. Copied, not
    imported, per this codebase's convention that routers keep their own private helpers."""
    return {k: (v.strip() or None) if isinstance(v, str) else v for k, v in vals.items()}


def _reject_null_required(vals: dict, required: tuple[str, ...]) -> None:
    for k in required:
        if k in vals and vals[k] is None:
            raise HTTPException(400, f"{k.replace('_', ' ')} cannot be empty")


def _validate_schedule(vals: dict) -> None:
    """The DB CHECKs (ca_recurrence_shape, ca_end_after_start), checked first so a bad
    combination is a clean 400 instead of an IntegrityError."""
    freq, interval = vals.get("frequency"), vals.get("interval_count")
    if (freq is None) != (interval is None):
        raise HTTPException(400, "frequency and interval_count must be set together")
    if freq is not None and freq not in cal.FREQUENCIES:
        raise HTTPException(400, f"frequency must be one of {', '.join(cal.FREQUENCIES)}")
    if interval is not None and interval <= 0:
        raise HTTPException(400, "interval_count must be a positive number")
    if vals.get("end_date") and vals.get("start_date") and vals["end_date"] < vals["start_date"]:
        raise HTTPException(400, "the end date cannot be before the start date")
    if vals.get("status") not in (None, "ACTIVE", "ARCHIVED"):
        raise HTTPException(400, "status must be ACTIVE or ARCHIVED")
    for k in ("title", "activity_type", "department"):
        if vals.get(k) and len(vals[k]) > 200:
            raise HTTPException(400, f"{k.replace('_', ' ')} is too long (200 characters at most)")


def _in_tenant(conn, table: str, tenant_id: str, row_id: str | None) -> bool:
    if row_id is None:
        return True
    tbl = t(table)
    return conn.execute(select(tbl.c.id).where(
        tbl.c.id == row_id, tbl.c.tenant_id == tenant_id)).first() is not None


def _validate_links(conn, tenant_id: str, vals: dict) -> None:
    for field, table, label in (("owner_person_id", "people", "owner"),
                                ("task_id", "tasks", "task"),
                                ("control_id", "controls", "control")):
        if field in vals and not _in_tenant(conn, table, tenant_id, vals[field]):
            raise HTTPException(400, f"{label} not found in this organisation")


def _dates(vals: dict) -> dict:
    """Calendar dates are days: drop any time part a client sends."""
    for k in ("start_date", "end_date", "due_date"):
        if vals.get(k):
            vals[k] = vals[k][:10]
    return vals


def _own_activity(conn, tenant_id: str, activity_id: str) -> dict:
    acts = t("calendar_activities")
    row = conn.execute(select(acts).where(
        acts.c.id == activity_id, acts.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "activity not found")
    return dict(row)


def _own_occurrence(conn, tenant_id: str, occurrence_id: str) -> dict:
    occ = t("calendar_occurrences")
    row = conn.execute(select(occ).where(
        occ.c.id == occurrence_id, occ.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "occurrence not found")
    return dict(row)


def _member_id(conn, tenant_id: str, user_id: str | None):
    m = t("tenant_members")
    return conn.execute(select(m.c.id).where(
        m.c.tenant_id == tenant_id, m.c.user_id == user_id)).scalar()


def _filters(
    year: int | None = Query(None, ge=1900, le=9999),
    activity_type: str | None = None, department: str | None = None,
    owner_person_id: str | None = None,
    status: str | None = Query(None, pattern=_STATUS_PATTERN),
    include_tasks: bool = False,
) -> dict:
    return {"year": year or int(today_iso()[:4]),
            "activity_type": (activity_type or "").strip() or None,
            "department": (department or "").strip() or None,
            "owner_person_id": owner_person_id or None,
            "status": status or None, "include_tasks": include_tasks}


def _rows(conn, user: Principal, f: dict) -> list[dict]:
    return cal.list_occurrences(conn, user.tenant_id, f["year"], f,
                                include_tasks=f["include_tasks"])


def _spawn_task(conn, tenant_id: str, act: dict, today: str) -> dict:
    """A tasks row for the activity, with the same recurrence, owned by the same person, first
    due at the activity's next open occurrence. Pins that occurrence to the new run."""
    if act["task_id"]:
        raise HTTPException(409, "this activity already has a linked task")
    occ = t("calendar_occurrences")
    base = select(occ.c.id, occ.c.due_date).where(
        occ.c.activity_id == act["id"], occ.c.tenant_id == tenant_id,
        occ.c.status.in_(cal.OPEN_STATUSES)).order_by(occ.c.due_date).limit(1)
    nxt = conn.execute(base.where(occ.c.due_date >= today)).mappings().first() \
        or conn.execute(base).mappings().first()
    due = nxt["due_date"][:10] if nxt else act["start_date"][:10]
    task_id, run_id = str(uuid.uuid4()), str(uuid.uuid4())
    conn.execute(insert(t("tasks")).values(
        id=task_id, tenant_id=tenant_id, title=act["title"], description=act["description"],
        frequency=act["frequency"], interval_count=act["interval_count"],
        assignee_person_id=act["owner_person_id"], control_id=act["control_id"],
        next_due_at=due, status="active", created_at=now_iso()))
    conn.execute(insert(t("task_runs")).values(
        id=run_id, tenant_id=tenant_id, task_id=task_id, due_at=due, status="pending"))
    acts = t("calendar_activities")
    conn.execute(update(acts).where(acts.c.id == act["id"]).values(task_id=task_id))
    if nxt:
        conn.execute(update(occ).where(occ.c.id == nxt["id"]).values(task_run_id=run_id))
    return {"task_id": task_id, "task_run_id": run_id, "next_due_at": due}


def _activity_out(conn, tenant_id: str, act: dict, counts: dict | None = None) -> dict:
    ppl, tasks, ctl = t("people"), t("tasks"), t("controls")
    owner = conn.execute(select(ppl.c.full_name).where(
        ppl.c.id == act["owner_person_id"])).scalar() if act["owner_person_id"] else None
    task_title = conn.execute(select(tasks.c.title).where(
        tasks.c.id == act["task_id"])).scalar() if act["task_id"] else None
    control = conn.execute(select(ctl.c.code, ctl.c.statement).where(
        ctl.c.id == act["control_id"])).mappings().first() if act["control_id"] else None
    return {**act, "owner_name": owner, "task_title": task_title,
            "control_code": control["code"] if control else None,
            "control_statement": control["statement"] if control else None,
            "recurrence": cal.recurrence_label(act["frequency"], act["interval_count"]),
            **({"counts": counts} if counts is not None else {})}


# ── reads ───────────────────────────────────────────────────────────────────────────────

@router.get("/years")
def years(user: Principal = Depends(require("tasks", "view")), conn=Depends(get_conn)):
    return {"years": cal.available_years(conn, user.tenant_id),
            "current": int(today_iso()[:4])}


@router.get("/occurrences")
def occurrences(f: dict = Depends(_filters), user: Principal = Depends(require("tasks", "view")),
                conn=Depends(get_conn)):
    return {"year": f["year"], "today": today_iso(), "occurrences": _rows(conn, user, f)}


@router.get("/occurrences/{occurrence_id}")
def occurrence_detail(occurrence_id: str, user: Principal = Depends(require("tasks", "view")),
                      conn=Depends(get_conn)):
    rows = cal.list_occurrences(conn, user.tenant_id, None, {"occurrence_id": occurrence_id})
    if not rows:
        raise HTTPException(404, "occurrence not found")
    return rows[0]


@router.get("/activities")
def list_activities(
    year: int | None = Query(None, ge=1900, le=9999),
    activity_type: str | None = None, department: str | None = None,
    owner_person_id: str | None = None,
    status: str | None = Query(None, pattern=_STATUS_PATTERN),
    user: Principal = Depends(require("tasks", "view")), conn=Depends(get_conn),
):
    """Activities matching the same filters as the occurrences. With a year (or a status),
    only activities with a matching occurrence in that year; `counts` is per effective status
    within it."""
    f = {"activity_type": (activity_type or "").strip() or None,
         "department": (department or "").strip() or None,
         "owner_person_id": owner_person_id or None, "status": status or None}
    acts = t("calendar_activities")
    q = select(acts).where(acts.c.tenant_id == user.tenant_id, *cal.activity_filters(acts, f)) \
        .order_by(acts.c.title, acts.c.id)
    rows = [dict(r) for r in conn.execute(q).mappings()]
    occ_rows = cal.list_occurrences(conn, user.tenant_id, year, f)
    counts: dict[str, dict[str, int]] = {}
    for o in occ_rows:
        c = counts.setdefault(o["activity_id"], {k: 0 for k in cal.STATUS_LABELS})
        c[o["effective_status"]] += 1
    if year is not None or f["status"]:
        rows = [r for r in rows if r["id"] in counts]
    empty = {k: 0 for k in cal.STATUS_LABELS}
    return [_activity_out(conn, user.tenant_id, r, counts.get(r["id"], dict(empty)))
            for r in rows]


@router.get("/activities/{activity_id}")
def activity_detail(activity_id: str, user: Principal = Depends(require("tasks", "view")),
                    conn=Depends(get_conn)):
    act = _own_activity(conn, user.tenant_id, activity_id)
    out = _activity_out(conn, user.tenant_id, act)
    out["occurrences"] = cal.list_occurrences(conn, user.tenant_id, None,
                                              {"activity_id": activity_id})
    return out


# ── activities ──────────────────────────────────────────────────────────────────────────

class ActivityIn(StrictModel):
    title: str
    description: str | None = None
    activity_type: str
    department: str | None = None
    owner_person_id: str | None = None
    start_date: IsoDate
    end_date: IsoDate = None
    frequency: str | None = None          # DAILY | WEEKLY | MONTHLY | QUARTERLY | YEARLY
    interval_count: int | None = None     # half-yearly = MONTHLY x 6
    task_id: str | None = None            # link an existing task …
    control_id: str | None = None
    create_task: bool = False             # … or spawn a new one with the same recurrence


@router.post("/activities", status_code=201)
def create_activity(body: ActivityIn, user: Principal = Depends(require("tasks", "add"))):
    vals = _dates(_norm(body.model_dump()))
    create_task = vals.pop("create_task")
    _reject_null_required(vals, ("title", "activity_type", "start_date"))
    _validate_schedule(vals)
    if create_task and vals.get("task_id"):
        raise HTTPException(400, "link an existing task or create a new one, not both")
    aid = str(uuid.uuid4())
    try:
        with engine.begin() as conn:
            _validate_links(conn, user.tenant_id, vals)
            conn.execute(insert(t("calendar_activities")).values(
                id=aid, tenant_id=user.tenant_id, status="ACTIVE",
                created_by_user_id=user.user_id, created_at=now_iso(), updated_at=now_iso(),
                **vals))
            act = _own_activity(conn, user.tenant_id, aid)
            created = cal.materialise(conn, user.tenant_id, act)
            spawned = _spawn_task(conn, user.tenant_id, act, today_iso()) if create_task else None
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"create calendar activity failed: {e}")
        raise HTTPException(500, "could not create the activity — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.activity_created", entity_type="calendar_activity",
                 entity_id=aid, detail={"title": vals["title"], "occurrences": created,
                                        "task_id": spawned["task_id"] if spawned else None})
    return {"id": aid, "occurrences_created": created,
            "task_id": spawned["task_id"] if spawned else vals.get("task_id")}


class ActivityPatch(StrictModel):
    title: str | None = None
    description: str | None = None
    activity_type: str | None = None
    department: str | None = None
    owner_person_id: str | None = None
    start_date: IsoDate = None
    end_date: IsoDate = None
    frequency: str | None = None
    interval_count: int | None = None
    task_id: str | None = None
    control_id: str | None = None
    status: str | None = None             # ACTIVE | ARCHIVED


@router.patch("/activities/{activity_id}")
def update_activity(activity_id: str, body: ActivityPatch,
                    scope: str = Query("future", pattern="^(future|all)$"),
                    user: Principal = Depends(require("tasks", "edit"))):
    """Edit a series. A change to its schedule (dates, recurrence, archived) regenerates the
    open occurrences — those due from today with scope=future, every one with scope=all. DONE
    and SKIPPED occurrences always stay as they are."""
    vals = _dates(_norm(body.model_dump(exclude_unset=True)))
    if not vals:
        return {"ok": True, "removed": 0, "created": 0}
    _reject_null_required(vals, ("title", "activity_type", "start_date", "status"))
    try:
        with engine.begin() as conn:
            cur = _own_activity(conn, user.tenant_id, activity_id)
            merged = {**cur, **vals}
            _validate_schedule(merged)
            _validate_links(conn, user.tenant_id, vals)
            acts = t("calendar_activities")
            conn.execute(update(acts).where(acts.c.id == activity_id,
                                            acts.c.tenant_id == user.tenant_id).values(**vals))
            changed = [k for k in _SCHEDULE_FIELDS if k in vals and vals[k] != cur[k]]
            result = {"removed": 0, "created": 0}
            if changed:
                result = cal.regenerate(conn, user.tenant_id,
                                        _own_activity(conn, user.tenant_id, activity_id), scope)
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"update calendar activity {activity_id} failed: {e}")
        raise HTTPException(500, "could not save the activity — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.activity_updated", entity_type="calendar_activity",
                 entity_id=activity_id, detail={**vals, "scope": scope, **result})
    return {"ok": True, **result}


@router.delete("/activities/{activity_id}")
def delete_activity(activity_id: str, user: Principal = Depends(require("tasks", "delete"))):
    """Refuses a series with any DONE occurrence: occurrences CASCADE, so a delete would erase
    the record that the activity was carried out (and its evidence link). Archive it instead,
    which stops future occurrences and keeps the history — the same rule as deleting a task."""
    occ = t("calendar_occurrences")
    try:
        with engine.begin() as conn:
            act = _own_activity(conn, user.tenant_id, activity_id)
            if conn.execute(select(occ.c.id).where(
                    occ.c.activity_id == activity_id, occ.c.tenant_id == user.tenant_id,
                    occ.c.status == "DONE")).first() is not None:
                raise HTTPException(409, "this activity has completed occurrences and cannot "
                                         "be deleted — archive it instead")
            acts = t("calendar_activities")
            conn.execute(sqldelete(acts).where(acts.c.id == activity_id,
                                               acts.c.tenant_id == user.tenant_id))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"delete calendar activity {activity_id} failed: {e}")
        raise HTTPException(500, "could not delete the activity — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.activity_deleted", entity_type="calendar_activity",
                 entity_id=activity_id, detail={"title": act["title"]})
    return {"ok": True}


@router.post("/activities/{activity_id}/create-task", status_code=201)
def create_task(activity_id: str, user: Principal = Depends(require("tasks", "add"))):
    try:
        with engine.begin() as conn:
            act = _own_activity(conn, user.tenant_id, activity_id)
            out = _spawn_task(conn, user.tenant_id, act, today_iso())
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"create task for calendar activity {activity_id} failed: {e}")
        raise HTTPException(500, "could not create the task — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.task_created", entity_type="calendar_activity",
                 entity_id=activity_id, detail=out)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="task.created", entity_type="task", entity_id=out["task_id"])
    return out


# ── occurrences ─────────────────────────────────────────────────────────────────────────

class OccurrencePatch(StrictModel):
    status: str | None = None             # PLANNED | IN_PROGRESS | DONE | SKIPPED
    notes: str | None = None
    due_date: IsoDate = None              # reschedule this one occurrence
    evidence_id: str | None = None        # pick something already in the vault
    task_run_id: str | None = None


def _status_values(cur: dict, status: str, user: Principal) -> dict:
    if status not in cal.OCCURRENCE_STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(cal.OCCURRENCE_STATUSES)}")
    if status == "DONE":
        if cur["status"] == "DONE":
            return {"status": status}
        return {"status": status, "completed_at": now_iso(), "completed_by_user_id": user.user_id}
    return {"status": status, "completed_at": None, "completed_by_user_id": None}


@router.patch("/occurrences/{occurrence_id}")
def update_occurrence(occurrence_id: str, body: OccurrencePatch,
                      user: Principal = Depends(require("tasks", "edit"))):
    vals = _dates(_norm(body.model_dump(exclude_unset=True)))
    if not vals:
        return {"ok": True}
    _reject_null_required(vals, ("status", "due_date"))
    if vals.get("status"):
        vals["status"] = vals["status"].upper()
    occ = t("calendar_occurrences")
    try:
        with engine.begin() as conn:
            cur = _own_occurrence(conn, user.tenant_id, occurrence_id)
            out = dict(vals)
            if "status" in vals:
                out.update(_status_values(cur, vals["status"], user))
            if "evidence_id" in vals and not _in_tenant(conn, "evidence", user.tenant_id,
                                                        vals["evidence_id"]):
                raise HTTPException(400, "evidence not found in this organisation")
            if "task_run_id" in vals and not _in_tenant(conn, "task_runs", user.tenant_id,
                                                        vals["task_run_id"]):
                raise HTTPException(400, "task run not found in this organisation")
            if "due_date" in vals and vals["due_date"] != cur["due_date"][:10]:
                if conn.execute(select(occ.c.id).where(
                        occ.c.activity_id == cur["activity_id"],
                        occ.c.due_date == vals["due_date"], occ.c.id != occurrence_id)).first():
                    raise HTTPException(409, "this activity already has an occurrence on that date")
                original = cur["rescheduled_from"] or cur["due_date"][:10]
                # Moving it back onto its series date is no longer a reschedule.
                out["rescheduled_from"] = None if vals["due_date"] == original else original
                # The reminders were for the old date; re-arm them for the new one.
                out["due_soon_notified_at"] = None
                out["overdue_notified_at"] = None
            conn.execute(update(occ).where(occ.c.id == occurrence_id,
                                           occ.c.tenant_id == user.tenant_id).values(**out))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"update calendar occurrence {occurrence_id} failed: {e}")
        raise HTTPException(500, "could not save the occurrence — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.occurrence_updated", entity_type="calendar_occurrence",
                 entity_id=occurrence_id, detail=vals)
    return {"ok": True}


@router.post("/occurrences/{occurrence_id}/complete")
async def complete_occurrence(
    occurrence_id: str,
    notes: str | None = Form(None),
    evidence_id: str | None = Form(None, description="pick an existing vault item"),
    evidence_type: str = Form("Report", description="for an uploaded file"),
    file: UploadFile | None = File(None),
    user: Principal = Depends(require("tasks", "edit")),
):
    """Mark an occurrence DONE, optionally with its proof: an existing evidence item, or a file
    uploaded here (which also needs evidence.add). Completing one already DONE keeps its
    original completion time and only updates the notes and evidence."""
    evidence_id = (evidence_id or "").strip() or None
    notes = (notes or "").strip() or None
    if file is not None and not file.filename:
        file = None                       # an empty file input posts a nameless part
    if file is not None and evidence_id:
        raise HTTPException(400, "upload a file or pick existing evidence, not both")
    if file is not None and ("evidence", "add") not in load_permissions(user):
        raise HTTPException(403, f"You do not have permission to add {MODULE_LABELS['evidence']}.")
    evidence_type = evidence_type.strip()
    if file is not None and (not evidence_type or len(evidence_type) > 100):
        raise HTTPException(400, "evidence type is required (up to 100 characters)")

    data = await file.read() if file is not None else None
    if data is not None and len(data) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, f"{file.filename} exceeds {settings.max_upload_mb} MB")
    # Refuse a bad occurrence before anything is written to the vault, so no orphaned files.
    with engine.connect() as conn:
        _own_occurrence(conn, user.tenant_id, occurrence_id)
    stored = storage.save(user.tenant_id, data, file.filename) if data is not None else None

    occ = t("calendar_occurrences")
    try:
        with engine.begin() as conn:
            cur = _own_occurrence(conn, user.tenant_id, occurrence_id)
            if evidence_id and not _in_tenant(conn, "evidence", user.tenant_id, evidence_id):
                raise HTTPException(400, "evidence not found in this organisation")
            if stored is not None:
                key, sha, size = stored
                member_id = _member_id(conn, user.tenant_id, user.user_id)
                file_id, evidence_id = str(uuid.uuid4()), str(uuid.uuid4())
                conn.execute(insert(t("files")).values(
                    id=file_id, tenant_id=user.tenant_id, storage_key=key,
                    original_name=file.filename, mime_type=file.content_type,
                    size_bytes=size, sha256=sha, uploaded_by_member_id=member_id,
                    created_at=now_iso()))
                conn.execute(insert(t("evidence")).values(
                    id=evidence_id, tenant_id=user.tenant_id,
                    title=Path(file.filename).stem or "upload", evidence_type=evidence_type,
                    file_id=file_id, created_by_member_id=member_id, created_at=now_iso()))
            vals = _status_values(cur, "DONE", user)
            if notes is not None:
                vals["notes"] = notes
            if evidence_id:
                vals["evidence_id"] = evidence_id
            conn.execute(update(occ).where(occ.c.id == occurrence_id,
                                           occ.c.tenant_id == user.tenant_id).values(**vals))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"complete calendar occurrence {occurrence_id} failed: {e}")
        raise HTTPException(500, "could not complete the occurrence — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.occurrence_completed", entity_type="calendar_occurrence",
                 entity_id=occurrence_id,
                 detail={"evidence_id": evidence_id, "uploaded": stored is not None})
    return {"completed": True, "evidence_id": evidence_id}


# ── exports ─────────────────────────────────────────────────────────────────────────────

def _export_name(f: dict, ext: str) -> str:
    return f"compliance-calendar-{f['year']}.{ext}"


def _log_export(user: Principal, f: dict, fmt: str, n: int) -> None:
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.exported", entity_type="calendar", entity_id=None,
                 detail={"format": fmt, "rows": n, **{k: v for k, v in f.items() if v}})


@router.get("/export.csv")
def export_csv(f: dict = Depends(_filters), user: Principal = Depends(require("tasks", "view")),
               conn=Depends(get_conn)):
    try:
        rows = _rows(conn, user, f)
        body = cal.build_csv(rows).encode("utf-8-sig")
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"calendar CSV export failed: {e}")
        raise HTTPException(500, "could not build the export — try again")
    _log_export(user, f, "csv", len(rows))
    return Response(body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(_export_name(f, "csv"))})


@router.get("/export.ics")
def export_ics(f: dict = Depends(_filters), user: Principal = Depends(require("tasks", "view")),
               conn=Depends(get_conn)):
    try:
        rows = _rows(conn, user, f)
        body = cal.build_ics(rows, calendar_name=calendar_reports.title_for(f["year"]))
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"calendar ICS export failed: {e}")
        raise HTTPException(500, "could not build the export — try again")
    _log_export(user, f, "ics", len(rows))
    return Response(body.encode("utf-8"), media_type="text/calendar; charset=utf-8",
                    headers={"Content-Disposition": attachment(_export_name(f, "ics"))})


@router.get("/export.pdf")
def export_pdf(f: dict = Depends(_filters), user: Principal = Depends(require("tasks", "view")),
               conn=Depends(get_conn)):
    try:
        rows = _rows(conn, user, f)
        shown = dict(f)
        if f["owner_person_id"]:
            ppl = t("people")
            shown["owner_name"] = conn.execute(select(ppl.c.full_name).where(
                ppl.c.id == f["owner_person_id"], ppl.c.tenant_id == user.tenant_id)).scalar()
        if f["status"]:
            shown["status"] = cal.STATUS_LABELS[f["status"].upper()]
        pdf = calendar_reports.render_calendar_pdf(conn, user.tenant_id, f["year"], rows, shown,
                                                   today_iso())
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"calendar PDF export failed: {e}")
        raise HTTPException(500, "could not build the export — try again")
    _log_export(user, f, "pdf", len(rows))
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(_export_name(f, "pdf"))})
