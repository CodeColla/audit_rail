"""Outbound webhook endpoints (#30). Admin-only: the `org` module is in ADMIN_MODULES."""

from __future__ import annotations

import uuid
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete as sqldelete, insert, select, update

from api.core import activity, webhooks
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.permissions import require
from api.core.util import StrictModel, now_iso

router = APIRouter(prefix="/webhooks", tags=["webhooks"])

_STATUSES = ("ACTIVE", "DISABLED")
_DELIVERIES_SHOWN = 50


class WebhookIn(StrictModel):
    url: str
    description: str | None = None
    event_types: list[str]


class WebhookPatch(StrictModel):
    url: str | None = None
    description: str | None = None
    event_types: list[str] | None = None
    status: str | None = None   # ACTIVE re-enables and clears the failure count


def _check_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise HTTPException(400, "the URL must start with https:// (or http:// for a local test)")
    if len(url) > 2000:
        raise HTTPException(400, "the URL is too long")
    return url


def _check_events(event_types: list[str]) -> list[str]:
    picked = list(dict.fromkeys(e.strip() for e in event_types if e and e.strip()))
    if not picked:
        raise HTTPException(400, "pick at least one event type")
    unknown = [e for e in picked if e not in webhooks.EVENT_TYPES]
    if unknown:
        raise HTTPException(400, f"unknown event type(s): {', '.join(unknown)}")
    return picked


def _own_endpoint(conn, tenant_id: str, endpoint_id: str) -> dict:
    eps = t("webhook_endpoints")
    row = conn.execute(select(eps).where(eps.c.id == endpoint_id,
                                         eps.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "webhook endpoint not found")
    return dict(row)


def _public(row: dict) -> dict:
    """Everything except the signing secret, which is shown once at creation and never again."""
    return {k: row[k] for k in ("id", "url", "description", "event_types", "status",
                                "disabled_reason", "consecutive_failures", "created_at",
                                "updated_at")}


@router.get("/event-types")
def event_types(user: Principal = Depends(require("org", "view"))):
    return {"event_types": list(webhooks.EVENT_TYPES),
            "retry_delays_seconds": list(webhooks.RETRY_DELAYS_SECONDS),
            "max_attempts": webhooks.MAX_ATTEMPTS,
            "disable_after_consecutive_failures": webhooks.DISABLE_AFTER_CONSECUTIVE_FAILURES}


@router.get("")
def list_endpoints(user: Principal = Depends(require("org", "view")),
                   conn=Depends(get_conn)):
    eps = t("webhook_endpoints")
    rows = conn.execute(select(eps).where(eps.c.tenant_id == user.tenant_id)
                        .order_by(eps.c.created_at)).mappings().all()
    return {"endpoints": [_public(dict(r)) for r in rows]}


@router.post("", status_code=201)
def create_endpoint(body: WebhookIn, user: Principal = Depends(require("org", "add"))):
    url, events = _check_url(body.url), _check_events(body.event_types)
    eid, now, secret = str(uuid.uuid4()), now_iso(), webhooks.new_signing_secret()
    with engine.begin() as conn:
        member = t("tenant_members")
        member_id = conn.execute(select(member.c.id).where(
            member.c.tenant_id == user.tenant_id,
            member.c.user_id == user.user_id)).scalar()
        conn.execute(insert(t("webhook_endpoints")).values(
            id=eid, tenant_id=user.tenant_id, url=url,
            description=(body.description or "").strip() or None,
            signing_secret=secret, event_types=events, status="ACTIVE",
            consecutive_failures=0, created_by_member_id=member_id,
            created_at=now, updated_at=now))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="webhook.created", entity_type="webhook_endpoint", entity_id=eid,
                 detail={"event_types": events})
    # The only time the secret leaves the server. The caller must copy it now.
    return {**_public({"id": eid, "url": url, "description": body.description,
                       "event_types": events, "status": "ACTIVE", "disabled_reason": None,
                       "consecutive_failures": 0, "created_at": now, "updated_at": now}),
            "signing_secret": secret}


@router.patch("/{endpoint_id}")
def update_endpoint(endpoint_id: str, body: WebhookPatch,
                    user: Principal = Depends(require("org", "edit"))):
    values: dict = {"updated_at": now_iso()}
    if body.url is not None:
        values["url"] = _check_url(body.url)
    if body.description is not None:
        values["description"] = body.description.strip() or None
    if body.event_types is not None:
        values["event_types"] = _check_events(body.event_types)
    if body.status is not None:
        if body.status not in _STATUSES:
            raise HTTPException(400, "status must be ACTIVE or DISABLED")
        values["status"] = body.status
        if body.status == "ACTIVE":
            values.update(consecutive_failures=0, disabled_reason=None)
        else:
            values["disabled_reason"] = None  # switched off by hand, not by the failure rule
    with engine.begin() as conn:
        _own_endpoint(conn, user.tenant_id, endpoint_id)
        eps = t("webhook_endpoints")
        conn.execute(update(eps).where(eps.c.id == endpoint_id).values(**values))
        row = conn.execute(select(eps).where(eps.c.id == endpoint_id)).mappings().first()
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="webhook.updated", entity_type="webhook_endpoint",
                 entity_id=endpoint_id,
                 detail={k: v for k, v in values.items() if k != "updated_at"})
    return _public(dict(row))


@router.delete("/{endpoint_id}", status_code=204)
def delete_endpoint(endpoint_id: str, user: Principal = Depends(require("org", "edit"))):
    with engine.begin() as conn:
        _own_endpoint(conn, user.tenant_id, endpoint_id)
        eps = t("webhook_endpoints")
        conn.execute(sqldelete(eps).where(eps.c.id == endpoint_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="webhook.deleted", entity_type="webhook_endpoint",
                 entity_id=endpoint_id)
    return None


@router.post("/{endpoint_id}/test")
def test_endpoint(endpoint_id: str, user: Principal = Depends(require("org", "edit"))):
    with engine.begin() as conn:
        endpoint = _own_endpoint(conn, user.tenant_id, endpoint_id)
    return webhooks.send_test(endpoint)


@router.get("/{endpoint_id}/deliveries")
def list_deliveries(endpoint_id: str, user: Principal = Depends(require("org", "view")),
                    conn=Depends(get_conn)):
    _own_endpoint(conn, user.tenant_id, endpoint_id)
    dl, att = t("webhook_deliveries"), t("webhook_delivery_attempts")
    rows = conn.execute(select(dl).where(dl.c.endpoint_id == endpoint_id,
                                         dl.c.tenant_id == user.tenant_id)
                        .order_by(dl.c.created_at.desc()).limit(_DELIVERIES_SHOWN)
                        ).mappings().all()
    out = []
    for r in rows:
        attempts = conn.execute(select(att).where(att.c.delivery_id == r["id"])
                                .order_by(att.c.attempt)).mappings().all()
        out.append({
            "id": r["id"], "event_type": r["event_type"], "status": r["status"],
            "attempts": r["attempts"], "last_error": r["last_error"],
            "created_at": r["created_at"], "delivered_at": r["delivered_at"],
            "attempt_log": [{"attempt": a["attempt"], "response_status": a["response_status"],
                             "error": a["error"], "attempted_at": a["attempted_at"]}
                            for a in attempts],
        })
    return {"deliveries": out}
