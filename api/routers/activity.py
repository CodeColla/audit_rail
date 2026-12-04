"""Activity log — read and CSV export of the tamper-evident audit trail (#24).

Read-only by design: `activity_log` is append-only (trg_activity_immutable), and nothing here
writes to it except the `activity.exported` record of an export.
"""

from __future__ import annotations

import csv
import datetime as dt
import io

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func, select

from api.core import activity
from api.core.auth import Principal
from api.core.database import get_conn, t
from api.core.permissions import require

router = APIRouter(prefix="/activity", tags=["activity"])

#: Hard ceiling on CSV rows. Above it the export is refused (not truncated): a silently cut
#: audit file looks complete and is not.
EXPORT_ROW_CAP = 50_000
PREVIEW_MAX = 500

CSV_COLUMNS = ["created_at", "seq", "actor_kind", "actor_user_id", "actor_name", "actor_email",
               "actor_label", "action", "entity_type", "entity_id", "detail", "prev_hash",
               "entry_hash"]

#: A spreadsheet treats a cell starting with these as a formula. Names, labels and details are
#: user-controlled text, so they get a leading apostrophe.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _parse_day(value: str | None, field: str) -> dt.date | None:
    if not value:
        return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        raise HTTPException(400, f"{field} must be a date in YYYY-MM-DD form")


def _filters(
    date_from: str | None, date_to: str | None, actor_user_id: str | None,
    action: str | None, entity_type: str | None, entity_id: str | None,
) -> dict:
    return {
        "date_from": _parse_day(date_from, "date_from"),
        "date_to": _parse_day(date_to, "date_to"),
        "actor_user_id": actor_user_id or None,
        "action": action or None,
        "entity_type": entity_type or None,
        "entity_id": entity_id or None,
    }


def _where(a, tenant_id: str, f: dict) -> list:
    conds = [a.c.tenant_id == tenant_id]
    # created_at is fixed-width ISO-8601 UTC text, so string comparison is chronological.
    if f["date_from"]:
        conds.append(a.c.created_at >= f"{f['date_from'].isoformat()}T00:00:00Z")
    if f["date_to"]:
        conds.append(a.c.created_at < f"{(f['date_to'] + dt.timedelta(days=1)).isoformat()}T00:00:00Z")
    if f["actor_user_id"]:
        conds.append(a.c.actor_user_id == f["actor_user_id"])
    if f["action"]:
        conds.append(a.c.action == f["action"])
    if f["entity_type"]:
        conds.append(a.c.entity_type == f["entity_type"])
    if f["entity_id"]:
        conds.append(a.c.entity_id == f["entity_id"])
    return conds


def _query(tenant_id: str, f: dict):
    a, u = t("activity_log"), t("users")
    return (
        select(
            a.c.created_at, a.c.seq, a.c.actor_kind, a.c.actor_user_id,
            u.c.full_name.label("actor_name"), u.c.email.label("actor_email"),
            a.c.actor_label, a.c.action, a.c.entity_type, a.c.entity_id, a.c.detail,
            a.c.prev_hash, a.c.entry_hash,
        )
        .select_from(a.outerjoin(u, u.c.id == a.c.actor_user_id))
        .where(*_where(a, tenant_id, f))
    )


def _cell(value) -> str:
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


@router.get("/actors")
def actors(user: Principal = Depends(require("reports", "view")), conn=Depends(get_conn)):
    """Distinct users who appear in this organisation's log, for the actor filter."""
    a, u = t("activity_log"), t("users")
    rows = conn.execute(
        select(a.c.actor_user_id, u.c.full_name, u.c.email)
        .select_from(a.outerjoin(u, u.c.id == a.c.actor_user_id))
        .where(a.c.tenant_id == user.tenant_id, a.c.actor_user_id.isnot(None))
        .distinct()
        .order_by(u.c.full_name, u.c.email)
    ).mappings().all()
    return [{"user_id": r["actor_user_id"], "name": r["full_name"] or r["email"] or r["actor_user_id"]}
            for r in rows]


@router.get("")
def preview(
    date_from: str | None = None, date_to: str | None = None,
    actor_user_id: str | None = None, action: str | None = None,
    entity_type: str | None = None, entity_id: str | None = None,
    limit: int = Query(100, ge=1, le=PREVIEW_MAX),
    user: Principal = Depends(require("reports", "view")), conn=Depends(get_conn),
):
    f = _filters(date_from, date_to, actor_user_id, action, entity_type, entity_id)
    a = t("activity_log")
    total = conn.execute(select(func.count()).select_from(a).where(*_where(a, user.tenant_id, f))).scalar()
    rows = conn.execute(
        _query(user.tenant_id, f).order_by(a.c.seq.desc()).limit(limit)
    ).mappings().all()
    return {"total": total, "rows": [dict(r) for r in rows]}


@router.get("/export.csv")
def export_csv(
    date_from: str | None = None, date_to: str | None = None,
    actor_user_id: str | None = None, action: str | None = None,
    entity_type: str | None = None, entity_id: str | None = None,
    user: Principal = Depends(require("reports", "view")), conn=Depends(get_conn),
):
    f = _filters(date_from, date_to, actor_user_id, action, entity_type, entity_id)
    a = t("activity_log")
    total = conn.execute(select(func.count()).select_from(a).where(*_where(a, user.tenant_id, f))).scalar()
    if total > EXPORT_ROW_CAP:
        raise HTTPException(
            400,
            f"This filter matches {total:,} rows; the export limit is {EXPORT_ROW_CAP:,}. "
            "Narrow the date range and download in parts.")

    rows = conn.execute(_query(user.tenant_id, f).order_by(a.c.seq.asc())).mappings().all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for r in rows:
        writer.writerow([_cell(r[c]) for c in CSV_COLUMNS])

    # Logged after the rows are read, so the file is a snapshot that excludes its own record.
    activity.log(
        tenant_id=user.tenant_id, actor_user_id=user.user_id, action="activity.exported",
        entity_type="activity_log",
        detail={**{k: (v.isoformat() if isinstance(v, dt.date) else v) for k, v in f.items()},
                "row_count": len(rows)})

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    # utf-8-sig: a BOM so Excel reads non-ASCII names correctly. Still UTF-8.
    return Response(
        content=buf.getvalue().encode("utf-8-sig"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="activity-log-{stamp}.csv"'})
