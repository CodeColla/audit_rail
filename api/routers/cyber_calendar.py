"""Cyber Calendar (1.6.0 #91): the merged feed behind the Tasks page's "Cyber calendar" tab,
CRUD for the custom "other" events, and an ICS export of what is on screen.

Every route needs `tasks.view` (writes: tasks.add / edit / delete), like the compliance calendar.
On top of that, the feed reads each source only if the caller can view the module that owns it
(api/domain/cyber_calendar.SOURCES), so permission filtering happens per source in Python and
`v_work_queue` is untouched. GET /tasks/calendar stays as it was for its other callers.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import delete as sqldelete, insert, select, update

from api.core import activity
from api.core.auth import Principal
from api.core.config import settings
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import load_permissions, require
from api.core.util import StrictModel, now_iso, today_iso
from api.domain import cyber_calendar as cc
from api.rendering.filenames import attachment

router = APIRouter(prefix="/cyber-calendar", tags=["cyber-calendar"])

_DAY = r"^\d{4}-\d{2}-\d{2}$"
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")
#: The longest one custom event may run (a change freeze over a quarter, say), so a typo in the
#: year cannot paint every day of a decade.
_MAX_EVENT_DAYS = 366


# ── helpers ─────────────────────────────────────────────────────────────────────────────

def _list_param(raw: str | None, allowed: tuple[str, ...], what: str) -> list[str] | None:
    if raw is None or not raw.strip():
        return None
    vals = [v.strip().lower() for v in raw.split(",") if v.strip()]
    bad = [v for v in vals if v not in allowed]
    if bad:
        raise HTTPException(400, f"unknown {what}: {', '.join(bad)} (use {', '.join(allowed)})")
    return vals


def _window(from_: str, to: str) -> tuple[str, str]:
    try:
        days = cc.range_days(from_, to)
    except ValueError:
        raise HTTPException(400, "from and to must be real dates (YYYY-MM-DD)")
    if days < 1:
        raise HTTPException(400, "to cannot be before from")
    if days > cc.MAX_RANGE_DAYS:
        raise HTTPException(400, f"the range is {days} days; ask for {cc.MAX_RANGE_DAYS} days at most")
    return from_, to


def _feed_args(
    from_: str = Query(..., alias="from", pattern=_DAY),
    to: str = Query(..., pattern=_DAY),
    layers: str | None = Query(None, description="comma-separated: tasks, compliance, other"),
    status: str | None = Query(None, description="comma-separated: upcoming, due, overdue, done, info"),
) -> dict:
    lo, hi = _window(from_, to)
    return {"lo": lo, "hi": hi,
            "layers": _list_param(layers, cc.LAYERS, "layer") or list(cc.LAYERS),
            "statuses": _list_param(status, cc.STATUSES, "status")}


def _feed(conn, user: Principal, a: dict) -> dict:
    return cc.feed(conn, user.tenant_id, load_permissions(user), a["lo"], a["hi"], today_iso(),
                   layers=a["layers"], statuses=a["statuses"])


def _own_event(conn, tenant_id: str, event_id: str) -> dict:
    e = t("calendar_events")
    row = conn.execute(select(e).where(e.c.id == event_id, e.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "event not found")
    return dict(row)


def _person_in_tenant(conn, tenant_id: str, person_id: str | None) -> None:
    if person_id is None:
        return
    ppl = t("people")
    if conn.execute(select(ppl.c.id).where(ppl.c.id == person_id, ppl.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, "owner not found in this organisation")


def _clean(vals: dict) -> dict:
    """Empty strings -> None, so a cleared field ends up NULL."""
    return {k: (v.strip() or None) if isinstance(v, str) else v for k, v in vals.items()}


def _shape(merged: dict) -> dict:
    """Normalise and check an event's dates as they will be stored. All-day events keep plain
    dates; timed ones keep YYYY-MM-DDTHH:MM, so both ends always compare as same-shape text."""
    all_day = bool(merged.get("all_day", True))
    start, end = merged.get("starts_on"), merged.get("ends_on") or merged.get("starts_on")
    if not start:
        raise HTTPException(400, "starts on is required")
    if all_day:
        start, end = start[:10], end[:10]
        ok = _DAY_RE.match(start) and _DAY_RE.match(end)
    else:
        if _DAY_RE.match(start) or _DAY_RE.match(end):
            raise HTTPException(400, "a timed event needs a start and end time (YYYY-MM-DDTHH:MM)")
        start, end = start[:16], end[:16]
        ok = _TIME_RE.match(start) and _TIME_RE.match(end)
    if not ok:
        raise HTTPException(400, "dates must be YYYY-MM-DD (all-day) or YYYY-MM-DDTHH:MM (timed)")
    try:
        span = cc.range_days(start[:10], end[:10])
    except ValueError:
        raise HTTPException(400, "dates must be real calendar dates")
    if end < start:
        raise HTTPException(400, "the end cannot be before the start")
    if span > _MAX_EVENT_DAYS:
        raise HTTPException(400, f"an event can run {_MAX_EVENT_DAYS} days at most")
    return {"all_day": all_day, "starts_on": start, "ends_on": end}


def _check_text(vals: dict) -> None:
    for k, n in (("title", 200), ("category", 100), ("description", 4000)):
        if vals.get(k) and len(vals[k]) > n:
            raise HTTPException(400, f"{k} is too long ({n} characters at most)")


def _event_out(conn, tenant_id: str, row: dict) -> dict:
    out = {**row, "event": cc.custom_event_out(row)}
    if row["owner_person_id"]:
        ppl = t("people")
        out["owner_name"] = conn.execute(select(ppl.c.full_name).where(
            ppl.c.id == row["owner_person_id"], ppl.c.tenant_id == tenant_id)).scalar()
    else:
        out["owner_name"] = None
    return out


# ── the feed ────────────────────────────────────────────────────────────────────────────

@router.get("/events")
def events(a: dict = Depends(_feed_args), user: Principal = Depends(require("tasks", "view")),
           conn=Depends(get_conn)):
    """Everything dated in [from, to] that the caller may see, oldest first, with per-layer
    counts and a `truncated` flag per layer (LAYER_CAP)."""
    try:
        return _feed(conn, user, a)
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"cyber calendar feed failed: {e}")
        raise HTTPException(500, "could not load the calendar — try again")


@router.get("/export.ics")
def export_ics(a: dict = Depends(_feed_args), user: Principal = Depends(require("tasks", "view")),
               conn=Depends(get_conn)):
    try:
        data = _feed(conn, user, a)
        body = cc.build_ics(data["events"], base_url=settings.public_base_url, stamp=now_iso(),
                            calendar_name="AuditRail Cyber Calendar")
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"cyber calendar ICS export failed: {e}")
        raise HTTPException(500, "could not build the export — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="calendar.exported",
                 entity_type="calendar", entity_id=None,
                 detail={"format": "ics", "view": "cyber", "rows": len(data["events"]),
                         "from": a["lo"], "to": a["hi"], "layers": a["layers"]})
    return Response(body.encode("utf-8"), media_type="text/calendar; charset=utf-8",
                    headers={"Content-Disposition": attachment(
                        f"cyber-calendar-{a['lo']}-to-{a['hi']}.ics")})


# ── custom events ───────────────────────────────────────────────────────────────────────

class EventIn(StrictModel):
    title: str
    description: str | None = None
    category: str | None = None           # lookup kind calendar_event_category; default Other
    starts_on: str
    ends_on: str | None = None            # defaults to starts_on
    all_day: bool = True
    owner_person_id: str | None = None


class EventPatch(StrictModel):
    title: str | None = None
    description: str | None = None
    category: str | None = None
    starts_on: str | None = None
    ends_on: str | None = None
    all_day: bool | None = None
    owner_person_id: str | None = None


@router.get("/custom-events")
def list_events(from_: str | None = Query(None, alias="from", pattern=_DAY),
                to: str | None = Query(None, pattern=_DAY),
                user: Principal = Depends(require("tasks", "view")), conn=Depends(get_conn)):
    e = t("calendar_events")
    q = select(e).where(e.c.tenant_id == user.tenant_id)
    if from_:
        q = q.where(e.c.ends_on >= from_)
    if to:
        q = q.where(e.c.starts_on < cc.day_after(to))
    rows = conn.execute(q.order_by(e.c.starts_on, e.c.id)).mappings().all()
    return [_event_out(conn, user.tenant_id, dict(r)) for r in rows]


@router.get("/custom-events/{event_id}")
def get_event(event_id: str, user: Principal = Depends(require("tasks", "view")),
              conn=Depends(get_conn)):
    return _event_out(conn, user.tenant_id, _own_event(conn, user.tenant_id, event_id))


@router.post("/custom-events", status_code=201)
def create_event(body: EventIn, user: Principal = Depends(require("tasks", "add"))):
    vals = _clean(body.model_dump())
    if not vals["title"]:
        raise HTTPException(400, "title cannot be empty")
    vals["category"] = vals["category"] or "Other"
    _check_text(vals)
    vals.update(_shape(vals))
    eid = str(uuid.uuid4())
    try:
        with engine.begin() as conn:
            _person_in_tenant(conn, user.tenant_id, vals["owner_person_id"])
            conn.execute(insert(t("calendar_events")).values(
                id=eid, tenant_id=user.tenant_id, created_by_user_id=user.user_id,
                created_at=now_iso(), updated_at=now_iso(), visibility="ORG", **vals))
            out = _event_out(conn, user.tenant_id, _own_event(conn, user.tenant_id, eid))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"create calendar event failed: {e}")
        raise HTTPException(500, "could not create the event — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.event_created", entity_type="calendar_event", entity_id=eid,
                 detail={"title": vals["title"], "category": vals["category"],
                         "starts_on": vals["starts_on"], "ends_on": vals["ends_on"]})
    return out


@router.patch("/custom-events/{event_id}")
def update_event(event_id: str, body: EventPatch, user: Principal = Depends(require("tasks", "edit"))):
    vals = _clean(body.model_dump(exclude_unset=True))
    for k in ("title", "starts_on", "all_day"):
        if k in vals and vals[k] is None:
            raise HTTPException(400, f"{k.replace('_', ' ')} cannot be empty")
    if "category" in vals and vals["category"] is None:
        vals["category"] = "Other"
    _check_text(vals)
    try:
        with engine.begin() as conn:
            cur = _own_event(conn, user.tenant_id, event_id)
            if not vals:
                return _event_out(conn, user.tenant_id, cur)
            if {"starts_on", "ends_on", "all_day"} & set(vals):
                merged = {**cur, **vals}
                if "starts_on" in vals and "ends_on" not in vals:
                    # Moving the start keeps the event's length instead of leaving the end
                    # behind (or ahead of) it.
                    merged["ends_on"] = _shift_end(cur, vals["starts_on"], merged.get("all_day", True))
                vals.update(_shape(merged))
            if "owner_person_id" in vals:
                _person_in_tenant(conn, user.tenant_id, vals["owner_person_id"])
            e = t("calendar_events")
            conn.execute(update(e).where(e.c.id == event_id, e.c.tenant_id == user.tenant_id)
                         .values(**vals))
            out = _event_out(conn, user.tenant_id, _own_event(conn, user.tenant_id, event_id))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"update calendar event {event_id} failed: {e}")
        raise HTTPException(500, "could not save the event — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.event_updated", entity_type="calendar_event",
                 entity_id=event_id, detail=vals)
    return out


def _shift_end(cur: dict, new_start: str, all_day: bool) -> str:
    """The current end moved by as many days as the start moved (times kept)."""
    try:
        delta = (dt.date.fromisoformat(new_start[:10]) - dt.date.fromisoformat(cur["starts_on"][:10])).days
    except ValueError:
        return new_start
    end_day = (dt.date.fromisoformat(cur["ends_on"][:10]) + dt.timedelta(days=delta)).isoformat()
    if all_day:
        return end_day
    end_time = cur["ends_on"][10:16] if len(cur["ends_on"]) > 10 else new_start[10:16]
    return end_day + end_time


@router.delete("/custom-events/{event_id}")
def delete_event(event_id: str, user: Principal = Depends(require("tasks", "delete"))):
    try:
        with engine.begin() as conn:
            cur = _own_event(conn, user.tenant_id, event_id)
            e = t("calendar_events")
            conn.execute(sqldelete(e).where(e.c.id == event_id, e.c.tenant_id == user.tenant_id))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"delete calendar event {event_id} failed: {e}")
        raise HTTPException(500, "could not delete the event — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="calendar.event_deleted", entity_type="calendar_event",
                 entity_id=event_id, detail={"title": cur["title"]})
    return {"ok": True}
