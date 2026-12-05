"""Authentication & authorization (M1).

- Passwords: argon2id via argon2-cffi.
- Sessions: stateless JWT (PyJWT), HS256, carrying the user id, tenant id and role.
- `get_current_user` is the default-deny gate every protected router depends on.
- Authorisation is api/permissions.require(module, action) — RBAC, resolved per
  request from the DB (see that module). `require_roles` was its coarse predecessor
  and is gone.

Tenancy: a token is scoped to exactly one tenant + role (the membership chosen at
login). Auditor guests are modeled separately (assessment_guests) and are out of
scope for M1 member auth — the principal shape leaves room for them (`kind`).
"""

from __future__ import annotations

import datetime as dt
import hmac
from typing import Iterable

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, text, update

from api.core import api_tokens
from api.core import activity
from api.core.config import settings
from api.core.database import engine, set_request_tenant, t

_ph = PasswordHasher()
_bearer = HTTPBearer(auto_error=False)


# ----------------------------------------------------------------- passwords

def hash_password(plain: str) -> str:
    return _ph.hash(plain)


def verify_password(plain: str, hashed: str | None) -> bool:
    if not hashed:
        return False
    try:
        return _ph.verify(hashed, plain)
    except VerifyMismatchError:
        return False


# --------------------------------------------------------------------- JWT

def create_access_token(*, user_id: str, tenant_id: str, role: str) -> str:
    # Whole-second iat/exp (NumericDate). PyJWT validates iat against a now() it FLOORS to
    # the second; a sub-second iat can land microscopically in the "future" and raise
    # ImmatureSignatureError on the very next request (~1 login in 10^5). Truncating fixes it.
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    payload = {
        "sub": user_id,
        "tid": tenant_id,
        "role": role,
        "kind": "member",
        "iat": now,
        "exp": now + dt.timedelta(hours=settings.jwt_expiry_hours),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_guest_token(*, user_id: str, assessment_id: str, tenant_id: str,
                       expires_at: str | None = None) -> str:
    """Auditor guest token: scoped to one assessment, expiring."""
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)   # whole-second iat/exp (see above)
    if expires_at:
        exp = dt.datetime.fromisoformat(expires_at[:10]).replace(
            hour=23, minute=59, tzinfo=dt.timezone.utc)
    else:
        exp = now + dt.timedelta(days=30)
    payload = {"sub": user_id, "aid": assessment_id, "tid": tenant_id, "role": "auditor",
               "kind": "guest", "iat": now, "exp": exp}
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def _decode(token: str) -> dict:
    try:
        # leeway=10s absorbs iat/exp second-boundary rounding (PyJWT floors its own "now",
        # so a just-issued token can look a hair early) and minor multi-host clock skew.
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm],
                          leeway=10)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")


# ------------------------------------------------------------- dependencies

class Principal(dict):
    """Current caller. Keys: user_id, tenant_id, role, kind, email, full_name,
    assessment_id (guests only), token_id (machine only).

    kind == "machine" is a scoped API token (#27). Its user_id is the token's linked login, or
    None for an unlinked read-only token. Its permissions come from api_token_permissions, not
    from a role.
    """

    @property
    def user_id(self) -> str:
        return self["user_id"]

    @property
    def tenant_id(self) -> str:
        return self["tenant_id"]

    @property
    def role(self) -> str:
        return self["role"]

    @property
    def kind(self) -> str:
        return self["kind"]

    @property
    def token_id(self) -> str | None:
        return self.get("token_id")


def _resolve_api_token(raw: str, request: Request) -> Principal:
    """Look up a `ar_live_` token. Every rejection is the same 401 shape as a bad JWT.

    The lookup is by prefix; the hash comparison is constant-time. Revocation and expiry are
    checked against the row on every request, so revoking takes effect immediately.
    """
    tokens, users = t("api_tokens"), t("users")
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Pre-tenant lookup: api_tokens is RLS-protected, and the tenant is only known from the
    # token row. api_token_tenant() is the narrow SECURITY DEFINER function for that (see #25).
    with engine.connect() as conn:
        tid = conn.execute(text("SELECT api_token_tenant(:p)"),
                           {"p": api_tokens.prefix_of(raw)}).scalar()
    set_request_tenant(tid)
    with engine.begin() as conn:
        row = conn.execute(
            select(tokens).where(tokens.c.token_prefix == api_tokens.prefix_of(raw))
        ).mappings().first()
        if row is None or not hmac.compare_digest(row["token_hash"],
                                                  api_tokens.hash_token(raw)):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")
        if row["revoked_at"]:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API token revoked")
        if row["expires_at"] and row["expires_at"] <= now:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API token expired")
        actor = None
        if row["actor_user_id"]:
            actor = conn.execute(
                select(users.c.email, users.c.full_name, users.c.status)
                .where(users.c.id == row["actor_user_id"])).mappings().first()
            if actor is None or actor["status"] == "disabled":
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User no longer active")
        conn.execute(update(tokens).where(tokens.c.id == row["id"])
                     .values(last_used_at=now))

    # Every use is audited under the token's own label, never as the admin who created it.
    activity.log(
        tenant_id=row["tenant_id"], actor_user_id=row["actor_user_id"],
        action="api_token.used", entity_type="api_token", entity_id=row["id"],
        detail={"label": row["name"], "method": request.method,
                "path": request.url.path})
    return Principal(
        user_id=row["actor_user_id"], tenant_id=row["tenant_id"], role=None,
        kind="machine", email=actor["email"] if actor else None,
        full_name=row["name"], assessment_id=None, token_id=row["id"],
    )


#: Endpoints a member may still call while their password must be changed: change it, see the
#: flag (`/auth/me`), and sign out. Everything else is refused, so the UI gate in App.tsx is a
#: convenience and not the only enforcement. Paths are as mounted (`/api` prefix).
PASSWORD_CHANGE_ALLOWED_PATHS = frozenset({
    "/api/auth/change-password", "/api/auth/me", "/api/auth/logout",
})
PASSWORD_CHANGE_HEADER = "X-Password-Change-Required"


def _enforce_password_change(request: Request, user_id: str) -> None:
    """403 every request but the few above while this login's password has expired or is a
    temporary one set by an admin (backdated past the 30-day limit, see people.invite_person)."""
    path = request.url.path.rstrip("/") or "/"
    if path in PASSWORD_CHANGE_ALLOWED_PATHS:
        return
    from api.domain import passwords      # lazy: passwords imports this module
    with engine.connect() as conn:
        if not passwords.is_expired(conn, user_id):
            return
    raise HTTPException(
        status.HTTP_403_FORBIDDEN, "Your password must be changed before you can continue.",
        headers={PASSWORD_CHANGE_HEADER: "1"})


def get_caller(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Principal:
    """Any authenticated caller — tenant member, auditor guest, or scoped API token."""
    if creds is None or not creds.credentials:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    if api_tokens.looks_like_api_token(creds.credentials):
        return _resolve_api_token(creds.credentials, request)
    claims = _decode(creds.credentials)
    users = t("users")
    with engine.connect() as conn:
        row = conn.execute(
            select(users.c.id, users.c.email, users.c.full_name, users.c.status)
            .where(users.c.id == claims.get("sub"))
        ).mappings().first()
    if row is None or row["status"] == "disabled":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User no longer active")
    # The signed token is the only source of the tenant for this request (RLS scope).
    # A token with no `tid` (old guest tokens) leaves the scope empty, so every query fails closed.
    set_request_tenant(claims.get("tid"))
    kind = claims.get("kind", "member")
    if kind == "member":
        _enforce_password_change(request, row["id"])
    return Principal(
        user_id=row["id"],
        tenant_id=claims.get("tid"),
        role=claims.get("role") or ("auditor" if kind == "guest" else None),
        kind=kind,
        email=row["email"],
        full_name=row["full_name"],
        assessment_id=claims.get("aid"),
    )


def get_current_user(caller: Principal = Depends(get_caller)) -> Principal:
    """Tenant-member callers only (guests and API tokens are rejected).

    Routes that use this instead of require() do not accept machine callers. That is deliberate:
    a token is only meant to reach routes that gate on a module x action grant.
    """
    if caller.kind != "member":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Member access required")
    return caller


def get_member_or_machine(caller: Principal = Depends(get_caller)) -> Principal:
    """Members and scoped API tokens. Guests are rejected. Used by require()."""
    if caller.kind not in ("member", "machine"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Member access required")
    return caller




def memberships(conn, user_id: str) -> list[dict]:
    """Every organisation this login belongs to, oldest first (a stable default).

    Goes through auth_memberships(): this runs before any tenant is known, and tenant_members
    is RLS-protected, so the lookup is the one narrow definer function (db/schema.sql)."""
    return [dict(r) for r in conn.execute(text(
        "SELECT tenant_id, role, tenant_name, super_admin_user_id, created_at, id "
        "FROM auth_memberships(:u)"), {"u": user_id}).mappings()]


def authenticate(email: str, password: str, tenant_id: str | None = None) -> Principal | None:
    """Verify credentials and resolve a tenant membership.

    `tenant_id` picks the organisation when the login belongs to several (P4 org switching).
    Without it we take the FIRST membership by a deterministic order — this used to be
    `.limit(1)` with no ORDER BY, so a multi-org user landed in an arbitrary organisation
    that could change between logins.
    """
    users = t("users")
    with engine.connect() as conn:
        u = conn.execute(
            select(users).where(users.c.email == email.lower().strip())
        ).mappings().first()
        if u is None or u["status"] == "disabled":
            return None
        if not verify_password(password, u["password_hash"]):
            return None
        mine = memberships(conn, u["id"])
    if not mine:
        return None
    m = next((x for x in mine if x["tenant_id"] == tenant_id), None) if tenant_id else mine[0]
    if m is None:
        return None                                   # asked for an org they don't belong to
    return Principal(
        user_id=u["id"], tenant_id=m["tenant_id"], role=m["role"],
        kind="member", email=u["email"], full_name=u["full_name"],
    )
