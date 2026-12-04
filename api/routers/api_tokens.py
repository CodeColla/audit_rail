"""Scoped API tokens for machine access (#27).

Managed by a member holding org.edit (list: org.view). Machine tokens cannot reach these routes:
get_current_user refuses them, so a token can never mint another token.

A grant can never exceed the creator's own permissions, or a holder of org.edit alone could
mint a token that does more than they can.
"""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import insert, select, update

from api.core import activity, api_tokens
from api.core.auth import Principal, get_current_user
from api.core.database import engine, t
from api.core.permissions import MODULES, VIEW, load_permissions, require
from api.core.util import StrictModel, now_iso

router = APIRouter(prefix="/api-tokens", tags=["api-tokens"])

MAX_NAME = 100


class TokenIn(StrictModel):
    name: str
    permissions: list[str]
    # YYYY-MM-DD: the token stops working at the end of that day (UTC). Omit for no expiry.
    expires_on: str | None = None
    # The login recorded as the author of anything this token writes. Required if any grant
    # is a write (anything other than view), because an unattributed write has no actor.
    actor_user_id: str | None = None


def _parse_grants(perms: list[str]) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for p in perms:
        module, _, action = str(p).partition(".")
        if action not in MODULES.get(module, ()):
            raise HTTPException(400, f"unknown permission {p!r}")
        out.add((module, action))
    return out


def _status(row: dict, now: str) -> str:
    if row["revoked_at"]:
        return "revoked"
    if row["expires_at"] and row["expires_at"] <= now:
        return "expired"
    return "active"


def _shape(row: dict, grants: list[tuple[str, str]], actor_email: str | None, now: str) -> dict:
    return {
        "id": row["id"], "name": row["name"], "token_prefix": row["token_prefix"],
        "permissions": sorted(f"{m}.{a}" for m, a in grants),
        "actor_user_id": row["actor_user_id"], "actor_email": actor_email,
        "created_at": row["created_at"], "expires_at": row["expires_at"],
        "last_used_at": row["last_used_at"], "revoked_at": row["revoked_at"],
        "status": _status(row, now),
    }


def _own_token(conn, tenant_id: str, token_id: str) -> dict:
    """The row only if it belongs to the caller's organisation (the tenant check is per router)."""
    tk = t("api_tokens")
    row = conn.execute(select(tk).where(tk.c.id == token_id,
                                        tk.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "API token not found")
    return dict(row)


def _grants_of(conn, token_id: str) -> list[tuple[str, str]]:
    tp = t("api_token_permissions")
    return [(r["module"], r["action"]) for r in conn.execute(
        select(tp.c.module, tp.c.action).where(tp.c.token_id == token_id)).mappings()]


def _email_of(conn, user_id: str | None) -> str | None:
    if not user_id:
        return None
    u = t("users")
    return conn.execute(select(u.c.email).where(u.c.id == user_id)).scalar()


@router.get("", dependencies=[Depends(require("org", "view"))])
def list_tokens(user: Principal = Depends(get_current_user)):
    tk = t("api_tokens")
    now = now_iso()
    with engine.connect() as conn:
        rows = [dict(r) for r in conn.execute(
            select(tk).where(tk.c.tenant_id == user.tenant_id)
            .order_by(tk.c.created_at.desc(), tk.c.id)).mappings()]
        return {"tokens": [
            _shape(r, _grants_of(conn, r["id"]), _email_of(conn, r["actor_user_id"]), now)
            for r in rows]}


@router.post("", status_code=201, dependencies=[Depends(require("org", "edit"))])
def create_token(body: TokenIn, user: Principal = Depends(get_current_user)):
    name = (body.name or "").strip()
    if not name or len(name) > MAX_NAME:
        raise HTTPException(400, f"a token needs a name of 1 to {MAX_NAME} characters")
    if not body.permissions:
        raise HTTPException(400, "choose at least one permission for the token")
    grants = _parse_grants(body.permissions)

    held = load_permissions(user)
    beyond = sorted(f"{m}.{a}" for m, a in grants - held)
    if beyond:
        raise HTTPException(400, "a token cannot grant permissions you do not hold: "
                                 + ", ".join(beyond))

    now = now_iso()
    expires_at = None
    if body.expires_on:
        try:
            day = dt.date.fromisoformat(body.expires_on)
        except ValueError:
            raise HTTPException(400, "expires_on must be a date, YYYY-MM-DD")
        expires_at = f"{day.isoformat()}T23:59:59Z"
        if expires_at <= now:
            raise HTTPException(400, "the expiry date has already passed")

    actor = body.actor_user_id or None
    writes = [g for g in grants if g[1] != VIEW]
    if writes and not actor:
        raise HTTPException(400, "a token that can write must be linked to a login, "
                                 "so its changes have an author in the audit trail")

    raw = api_tokens.generate()
    tid = str(uuid.uuid4())
    with engine.begin() as conn:
        if actor:
            m = t("tenant_members")
            ok = conn.execute(select(m.c.id).where(
                m.c.tenant_id == user.tenant_id, m.c.user_id == actor)).first()
            if not ok:
                raise HTTPException(400, "the linked login is not a member of this organisation")
        conn.execute(insert(t("api_tokens")).values(
            id=tid, tenant_id=user.tenant_id, name=name,
            token_prefix=api_tokens.prefix_of(raw), token_hash=api_tokens.hash_token(raw),
            created_by_user_id=user.user_id, actor_user_id=actor,
            expires_at=expires_at, created_at=now))
        if grants:
            conn.execute(insert(t("api_token_permissions")), [
                {"token_id": tid, "module": m_, "action": a} for m_, a in sorted(grants)])
        row = _own_token(conn, user.tenant_id, tid)
        shaped = _shape(row, sorted(grants), _email_of(conn, actor), now)

    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="api_token.created", entity_type="api_token", entity_id=tid,
                 detail={"label": name, "permissions": shaped["permissions"],
                         "linked_user_id": actor})
    # The raw value is returned exactly once. Nothing after this response can recover it.
    return {**shaped, "token": raw}


@router.post("/{token_id}/revoke", dependencies=[Depends(require("org", "edit"))])
def revoke_token(token_id: str, user: Principal = Depends(get_current_user)):
    with engine.begin() as conn:
        row = _own_token(conn, user.tenant_id, token_id)
        if row["revoked_at"]:
            return {"ok": True, "already_revoked": True}
        now = now_iso()
        conn.execute(update(t("api_tokens")).where(t("api_tokens").c.id == token_id)
                     .values(revoked_at=now))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="api_token.revoked", entity_type="api_token", entity_id=token_id,
                 detail={"label": row["name"]})
    return {"ok": True, "already_revoked": False}
