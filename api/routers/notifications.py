"""In-app notifications (M5): task overdue (task engine), certificate expiry (#68).

The list stays a bare JSON array, as it has been since M5; the unread total rides in the
`X-Unread-Count` header so the bell can show "12" while fetching only the latest few rows.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select, update

from api.core.auth import Principal
from api.core.permissions import require
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.util import now_iso

router = APIRouter(prefix="/notifications", tags=["notifications"])


@router.get("")
def list_notifications(response: Response, unread: bool = Query(False),
                       limit: int = Query(50, ge=1, le=200),
                       user: Principal = Depends(require("dashboard", "view")), conn=Depends(get_conn)):
    n = t("notifications")
    # scope by tenant too: a user who belongs to two tenants was shown both tenants'
    # notifications in whichever workspace they happened to be in
    mine = (n.c.user_id == user.user_id, n.c.tenant_id == user.tenant_id)
    q = select(n).where(*mine).order_by(n.c.created_at.desc(), n.c.id)
    if unread:
        q = q.where(n.c.read_at.is_(None))
    unread_count = conn.execute(select(func.count()).select_from(n).where(
        *mine, n.c.read_at.is_(None))).scalar()
    response.headers["X-Unread-Count"] = str(unread_count or 0)
    return [dict(x) for x in conn.execute(q.limit(limit)).mappings()]


# Declared before /{notification_id}/read so "read-all" is never taken for an id.
@router.post("/read-all")
def mark_all_read(user: Principal = Depends(require("dashboard", "view"))):
    n = t("notifications")
    try:
        with engine.begin() as conn:
            res = conn.execute(update(n).where(
                n.c.user_id == user.user_id, n.c.tenant_id == user.tenant_id,
                n.c.read_at.is_(None)).values(read_at=now_iso()))
            count = res.rowcount or 0
    except Exception as e:
        logger.error(f"mark all notifications read failed for user {user.user_id}: {e}")
        raise HTTPException(500, "could not mark notifications read — try again")
    return {"ok": True, "marked": count}


@router.post("/{notification_id}/read")
def mark_read(notification_id: str, user: Principal = Depends(require("dashboard", "view"))):
    n = t("notifications")
    with engine.begin() as conn:
        if conn.execute(select(n.c.id).where(
                n.c.id == notification_id, n.c.user_id == user.user_id,
                n.c.tenant_id == user.tenant_id)).first() is None:
            raise HTTPException(404, "notification not found")
        conn.execute(update(n).where(n.c.id == notification_id).values(read_at=now_iso()))
    return {"ok": True}
