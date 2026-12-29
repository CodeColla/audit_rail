"""Employee access register (#85): applications, who has access to each, and their history.

A standing record kept between access reviews: per application its owners and links (asset,
third party), and per account a grant with role, privilege level, access type, MFA, dates and a
status ACTIVE -> PENDING_REVOKE -> REVOKED. Every change writes an append-only event
(api/domain/access_register.py). Views by application, by person (the leaver check) and a
leavers list; CSV / xlsx import that reconciles a system's export against the register; CSV and
letterheaded PDF reports. Campaigns are built from it in api/routers/access_reviews.py
(`POST /access-reviews/{id}/sources/from-register`).

Permissions: the `access_register` module (Decision 8, 29 Dec 2026). PII: account names and
emails never go into activity_log.detail or a webhook, only ids and counts.

Every query filters on the caller's tenant: RLS is the backstop, not the only check.
"""

from __future__ import annotations

import csv
import functools
import inspect
import io
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status as http_status
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import case, delete as sqldelete, func, insert, or_, select, update

from api.core import activity
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import MODULE_LABELS, load_permissions, require
from api.core.util import IsoDate, StrictModel, add_months, now_iso, today_iso
from api.domain import access_register as reg
from api.domain import access_reviews as ar
from api.rendering import xlsx_io
from api.rendering.filenames import attachment

router = APIRouter(prefix="/access-register", tags=["access-register"])

MAX_FILE_BYTES = 2 * 1024 * 1024
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _safe(what: str):
    """The api/CLAUDE.md route pattern: intentional HTTP errors pass through unchanged; anything
    else is logged in full and answered with a generic 500 that leaks nothing."""
    def wrap(fn):
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def run_async(*a, **kw):
                try:
                    return await fn(*a, **kw)
                except HTTPException:
                    raise
                except Exception as e:
                    logger.error(f"access register: {what} failed: {e!r}")
                    raise HTTPException(500, "something went wrong — try again")
            return run_async

        @functools.wraps(fn)
        def run(*a, **kw):
            try:
                return fn(*a, **kw)
            except HTTPException:
                raise
            except Exception as e:
                logger.error(f"access register: {what} failed: {e!r}")
                raise HTTPException(500, "something went wrong — try again")
        return run
    return wrap


# --------------------------------------------------------------- helpers

def _also_require(user: Principal, module: str, action: str) -> None:
    if (module, action) not in load_permissions(user):
        raise HTTPException(http_status.HTTP_403_FORBIDDEN,
                            f"You do not have permission to {action} {MODULE_LABELS.get(module, module)}.")


def _app(conn, tenant_id: str, app_id: str, *, lock: bool = False) -> dict:
    a = t("applications")
    stmt = select(a).where(a.c.id == app_id, a.c.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "application not found")
    return dict(row)


def _grant(conn, tenant_id: str, grant_id: str, *, lock: bool = False) -> dict:
    g = t("application_access_grants")
    stmt = select(g).where(g.c.id == grant_id, g.c.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "access grant not found")
    return dict(row)


def _person(conn, tenant_id: str, person_id: str) -> dict:
    p = t("people")
    row = conn.execute(select(p.c.id, p.c.full_name, p.c.email, p.c.state, p.c.contract_end_date,
                              p.c.department).where(p.c.id == person_id, p.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "person not found")
    return dict(row)


def _ref_in_tenant(conn, tenant_id: str, table: str, ref_id: str | None, what: str) -> None:
    if not ref_id:
        return
    tbl = t(table)
    if conn.execute(select(tbl.c.id).where(tbl.c.id == ref_id, tbl.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, f"{what} not found in this organisation")


def _clean(text: str | None) -> str | None:
    text = (text or "").strip()
    return text or None


def _one_of(value: str | None, allowed: tuple[str, ...], what: str, *, nullable: bool = False) -> None:
    if value is None and nullable:
        return
    if value not in allowed:
        raise HTTPException(400, f"{what} must be one of: {', '.join(allowed)}")


def _names(conn, table: str, label: str, ids) -> dict[str, str]:
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    tbl = t(table)
    return {r[0]: r[1] for r in conn.execute(select(tbl.c.id, tbl.c[label]).where(tbl.c.id.in_(ids)))}


def _live_name_taken(conn, tenant_id: str, application_id: str, account_name: str,
                     except_id: str | None = None) -> bool:
    g = t("application_access_grants")
    stmt = select(g.c.id).where(g.c.tenant_id == tenant_id, g.c.application_id == application_id,
                                g.c.status.in_(reg.LIVE),
                                func.lower(g.c.account_name) == account_name.lower())
    if except_id:
        stmt = stmt.where(g.c.id != except_id)
    return conn.execute(stmt).first() is not None


def _person_by_email(conn, tenant_id: str, email: str | None) -> str | None:
    if not email:
        return None
    p = t("people")
    return conn.execute(select(p.c.id).where(p.c.tenant_id == tenant_id,
                                             func.lower(p.c.email) == email.lower())).scalar()


def _decorate_grants(conn, tenant_id: str, rows: list[dict]) -> list[dict]:
    """Add person, application and the derived flags each view shows."""
    p, a = t("people"), t("applications")
    pids = [r["person_id"] for r in rows if r["person_id"]]
    people = {r["id"]: dict(r) for r in conn.execute(
        select(p.c.id, p.c.full_name, p.c.state, p.c.contract_end_date).where(
            p.c.tenant_id == tenant_id, p.c.id.in_(pids or [""]))).mappings()}
    apps = {r["id"]: dict(r) for r in conn.execute(
        select(a.c.id, a.c.name, a.c.privileged_roles, a.c.status).where(
            a.c.tenant_id == tenant_id, a.c.id.in_([r["application_id"] for r in rows] or [""]))
    ).mappings()}
    today = today_iso()
    out = []
    for r in rows:
        person = people.get(r["person_id"])
        app = apps.get(r["application_id"], {})
        out.append({**r, "person_name": person["full_name"] if person else None,
                    "person_inactive": reg.person_inactive(person, today),
                    "application_name": app.get("name"), "application_status": app.get("status"),
                    "privileged": reg.is_privileged(r, app.get("privileged_roles")),
                    "expired": bool(r["status"] == "ACTIVE" and r["expires_at"]
                                    and r["expires_at"][:10] < today)})
    return out


def _grants(conn, tenant_id: str, *, application_id: str | None = None, person_id: str | None = None,
            statuses: tuple[str, ...] | None = None, q: str | None = None) -> list[dict]:
    g = t("application_access_grants")
    stmt = select(g).where(g.c.tenant_id == tenant_id)
    if application_id:
        stmt = stmt.where(g.c.application_id == application_id)
    if person_id:
        stmt = stmt.where(g.c.person_id == person_id)
    if statuses:
        stmt = stmt.where(g.c.status.in_(statuses))
    if q:
        needle = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(g.c.account_name).like(needle),
                              func.lower(func.coalesce(g.c.email, "")).like(needle),
                              func.lower(func.coalesce(g.c.role, "")).like(needle)))
    stmt = stmt.order_by(case({s: i for i, s in enumerate(reg.GRANT_STATUSES)}, value=g.c.status),
                         func.lower(g.c.account_name), g.c.id)
    return _decorate_grants(conn, tenant_id, [dict(r) for r in conn.execute(stmt).mappings()])


def _review_due(last: str | None, months: int | None) -> str | None:
    if not (last and months):
        return None
    return add_months(last[:10], months)


def _applications(conn, tenant_id: str, *, app_ids: list[str] | None = None,
                  status: str | None = None, q: str | None = None) -> list[dict]:
    a, g = t("applications"), t("application_access_grants")
    stmt = select(a).where(a.c.tenant_id == tenant_id)
    if app_ids is not None:
        stmt = stmt.where(a.c.id.in_(app_ids or [""]))
    if status:
        stmt = stmt.where(a.c.status == status)
    if q:
        needle = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(a.c.name).like(needle),
                              func.lower(func.coalesce(a.c.category, "")).like(needle)))
    rows = [dict(r) for r in conn.execute(stmt.order_by(func.lower(a.c.name), a.c.id)).mappings()]
    ids = [r["id"] for r in rows]
    live = conn.execute(select(g.c.application_id, g.c.status, g.c.privilege_level, g.c.role,
                               g.c.person_id, g.c.access_type, g.c.expires_at).where(
        g.c.tenant_id == tenant_id, g.c.application_id.in_(ids or [""]),
        g.c.status.in_(reg.LIVE))).mappings().all()
    people = _names(conn, "people", "full_name",
                    [r[k] for r in rows for k in ("business_owner_person_id", "technical_owner_person_id")])
    assets = _names(conn, "assets", "name", [r["asset_id"] for r in rows])
    tps = _names(conn, "third_parties", "name", [r["third_party_id"] for r in rows])
    reviewed = reg.last_reviews(conn, tenant_id, ids)
    today = today_iso()
    for r in rows:
        mine = [x for x in live if x["application_id"] == r["id"]]
        last = max([d for d in (r["last_reviewed_at"], reviewed.get(r["id"])) if d], default=None)
        due = _review_due(last, r["review_frequency_months"])
        r.update(
            business_owner_name=people.get(r["business_owner_person_id"]),
            technical_owner_name=people.get(r["technical_owner_person_id"]),
            asset_name=assets.get(r["asset_id"]), third_party_name=tps.get(r["third_party_id"]),
            last_review=last, review_due=due,
            review_overdue=bool(due and due < today and r["status"] == "ACTIVE"),
            counts={"active": sum(1 for x in mine if x["status"] == "ACTIVE"),
                    "pending_revoke": sum(1 for x in mine if x["status"] == "PENDING_REVOKE"),
                    "privileged": sum(1 for x in mine if reg.is_privileged(x, r["privileged_roles"])),
                    "unmatched": sum(1 for x in mine if not x["person_id"]
                                     and x["access_type"] in ("USER", "TEMPORARY")),
                    "expired": sum(1 for x in mine if x["status"] == "ACTIVE" and x["expires_at"]
                                   and x["expires_at"][:10] < today)})
    return rows


def _leavers(conn, tenant_id: str) -> list[dict]:
    """Live grants held by people who are INACTIVE or past their contract end date."""
    g, p = t("application_access_grants"), t("people")
    today = today_iso()
    stmt = (select(g).join(p, (p.c.id == g.c.person_id) & (p.c.tenant_id == g.c.tenant_id))
            .where(g.c.tenant_id == tenant_id, g.c.status.in_(reg.LIVE),
                   or_(p.c.state == "INACTIVE",
                       (p.c.contract_end_date.isnot(None))
                       & (func.substr(p.c.contract_end_date, 1, 10) < today)))
            .order_by(func.lower(p.c.full_name), func.lower(g.c.account_name), g.c.id))
    return _decorate_grants(conn, tenant_id, [dict(r) for r in conn.execute(stmt).mappings()])


async def _read_upload(file: UploadFile) -> bytes:
    raw = await file.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise HTTPException(413, "that file is larger than 2 MB; split it into several imports")
    if not raw:
        raise HTTPException(400, "that file is empty")
    return raw


def _parse_file(conn, tenant_id: str, raw: bytes) -> dict:
    try:
        headers, rows = xlsx_io.read_rows(raw)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    except Exception:                                            # noqa: BLE001
        raise HTTPException(400, "could not read that file — is it a .csv or .xlsx?") from None
    if not headers:
        raise HTTPException(400, "that file is empty")
    try:
        return reg.parse_import(conn, tenant_id, headers, rows)
    except reg.FileError as e:
        raise HTTPException(400, str(e)) from e


def _preview(conn, tenant_id: str, application_id: str, raw: bytes, *, lock: bool = False) -> dict:
    result = reg.reconcile(_parse_file(conn, tenant_id, raw),
                           reg.live_grants(conn, tenant_id, application_id, lock=lock))
    for r in result["rows"]:
        r["flags"] = [{"code": c, "label": ar.FLAG_LABELS[c], "reason": why} for c, why in r["flags"]]
    return result


# --------------------------------------------------------------- models

class ApplicationIn(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    category: Optional[str] = Field(default=None, max_length=120)
    asset_id: Optional[str] = None
    third_party_id: Optional[str] = None
    business_owner_person_id: Optional[str] = None
    technical_owner_person_id: Optional[str] = None
    criticality: str = "MEDIUM"
    auth_method: Optional[str] = None
    privileged_roles: list[str] = Field(default_factory=list, max_length=50)
    status: str = "ACTIVE"
    review_frequency_months: Optional[int] = Field(default=None, ge=1, le=60)
    last_reviewed_at: IsoDate = None


class ApplicationPatch(StrictModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    category: Optional[str] = Field(default=None, max_length=120)
    asset_id: Optional[str] = None
    third_party_id: Optional[str] = None
    business_owner_person_id: Optional[str] = None
    technical_owner_person_id: Optional[str] = None
    criticality: Optional[str] = None
    auth_method: Optional[str] = None
    privileged_roles: Optional[list[str]] = Field(default=None, max_length=50)
    status: Optional[str] = None
    review_frequency_months: Optional[int] = Field(default=None, ge=1, le=60)
    last_reviewed_at: IsoDate = None


class GrantIn(StrictModel):
    application_id: str
    person_id: Optional[str] = None
    account_name: Optional[str] = Field(default=None, max_length=200)
    email: Optional[str] = Field(default=None, max_length=320)
    role: Optional[str] = Field(default=None, max_length=200)
    privilege_level: str = "STANDARD"
    access_type: str = "USER"
    mfa_status: str = "UNKNOWN"
    last_login: IsoDate = None
    granted_at: IsoDate = None
    expires_at: IsoDate = None
    notes: Optional[str] = Field(default=None, max_length=2000)


class GrantPatch(StrictModel):
    person_id: Optional[str] = None
    account_name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    email: Optional[str] = Field(default=None, max_length=320)
    role: Optional[str] = Field(default=None, max_length=200)
    privilege_level: Optional[str] = None
    access_type: Optional[str] = None
    mfa_status: Optional[str] = None
    last_login: IsoDate = None
    granted_at: IsoDate = None
    expires_at: IsoDate = None
    notes: Optional[str] = Field(default=None, max_length=2000)
    #: ACTIVE <-> PENDING_REVOKE by hand. REVOKED only through /revoke, which needs a reason.
    status: Optional[str] = None
    reason: Optional[str] = Field(default=None, max_length=2000)


class RevokeIn(StrictModel):
    reason: str = Field(min_length=1, max_length=2000)
    revoked_at: IsoDate = None


def _app_values(body, sent: set[str], conn, tenant_id: str) -> dict:
    vals: dict = {}
    for k in sent:
        v = getattr(body, k)
        if k in ("name",):
            if not (v or "").strip():
                raise HTTPException(400, "an application needs a name")
            v = v.strip()
        elif k in ("description", "category"):
            v = _clean(v)
        elif k == "criticality":
            _one_of(v, reg.CRITICALITIES, "criticality")
        elif k == "auth_method":
            v = v or None
            _one_of(v, reg.AUTH_METHODS, "auth_method", nullable=True)
        elif k == "status":
            _one_of(v, reg.APP_STATUSES, "status")
        elif k == "privileged_roles":
            v = list(dict.fromkeys(r.strip() for r in (v or []) if r and r.strip()))
            if any(len(r) > 200 for r in v):
                raise HTTPException(400, "a privileged role name is longer than 200 characters")
        elif k in ("asset_id", "third_party_id", "business_owner_person_id", "technical_owner_person_id"):
            v = v or None
            table, what = {"asset_id": ("assets", "asset"), "third_party_id": ("third_parties", "third party"),
                           "business_owner_person_id": ("people", "business owner"),
                           "technical_owner_person_id": ("people", "technical owner")}[k]
            _ref_in_tenant(conn, tenant_id, table, v, what)
        vals[k] = v
    return vals


def _name_taken(conn, tenant_id: str, name: str, except_id: str | None = None) -> bool:
    a = t("applications")
    stmt = select(a.c.id).where(a.c.tenant_id == tenant_id, func.lower(a.c.name) == name.lower())
    if except_id:
        stmt = stmt.where(a.c.id != except_id)
    return conn.execute(stmt).first() is not None


# --------------------------------------------------------------- summary and lists

@router.get("/summary")
@_safe("summary")
def summary(user: Principal = Depends(require("access_register", "view")), conn=Depends(get_conn)):
    apps = _applications(conn, user.tenant_id, status="ACTIVE")
    return {"applications": len(apps),
            "active_grants": sum(a["counts"]["active"] for a in apps),
            "pending_revoke": sum(a["counts"]["pending_revoke"] for a in apps),
            "privileged": sum(a["counts"]["privileged"] for a in apps),
            "unmatched": sum(a["counts"]["unmatched"] for a in apps),
            "expired": sum(a["counts"]["expired"] for a in apps),
            "reviews_overdue": sum(1 for a in apps if a["review_overdue"]),
            "leavers": len(_leavers(conn, user.tenant_id))}


@router.get("/applications")
@_safe("list applications")
def list_applications(status: str | None = Query(None), q: str | None = Query(None, max_length=200),
                      user: Principal = Depends(require("access_register", "view")),
                      conn=Depends(get_conn)):
    if status:
        _one_of(status, reg.APP_STATUSES, "status")
    return _applications(conn, user.tenant_id, status=status, q=q if q and q.strip() else None)


@router.post("/applications", status_code=201)
@_safe("create application")
def create_application(body: ApplicationIn, user: Principal = Depends(require("access_register", "add"))):
    aid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        vals = _app_values(body, set(ApplicationIn.model_fields), conn, user.tenant_id)
        if _name_taken(conn, user.tenant_id, vals["name"]):
            raise HTTPException(409, "an application with that name already exists")
        conn.execute(insert(t("applications")).values(
            id=aid, tenant_id=user.tenant_id, created_by_user_id=user.user_id,
            created_at=now, updated_at=now, **vals))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_register.application_created", entity_type="application",
                 entity_id=aid, detail={"criticality": vals["criticality"]})
    return {"id": aid}


@router.get("/applications/{app_id}")
@_safe("application detail")
def application_detail(app_id: str, user: Principal = Depends(require("access_register", "view")),
                       conn=Depends(get_conn)):
    _app(conn, user.tenant_id, app_id)
    return _applications(conn, user.tenant_id, app_ids=[app_id])[0]


@router.patch("/applications/{app_id}")
@_safe("update application")
def update_application(app_id: str, body: ApplicationPatch,
                       user: Principal = Depends(require("access_register", "edit"))):
    sent = set(body.model_fields_set)
    with engine.begin() as conn:
        _app(conn, user.tenant_id, app_id, lock=True)
        vals = _app_values(body, sent, conn, user.tenant_id)
        if "name" in vals and _name_taken(conn, user.tenant_id, vals["name"], app_id):
            raise HTTPException(409, "an application with that name already exists")
        if vals:
            a = t("applications")
            conn.execute(update(a).where(a.c.id == app_id, a.c.tenant_id == user.tenant_id)
                         .values(**vals, updated_at=now_iso()))
    if vals:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="access_register.application_updated", entity_type="application",
                     entity_id=app_id, detail={"fields": sorted(vals)})
    return {"ok": True}


@router.delete("/applications/{app_id}")
@_safe("delete application")
def delete_application(app_id: str, user: Principal = Depends(require("access_register", "delete"))):
    with engine.begin() as conn:
        _app(conn, user.tenant_id, app_id, lock=True)
        g = t("application_access_grants")
        n = conn.execute(select(func.count()).where(g.c.tenant_id == user.tenant_id,
                                                    g.c.application_id == app_id)).scalar()
        if n:
            raise HTTPException(409, f"this application has {n} access record(s), so its history "
                                     "is evidence: retire it instead of deleting it")
        a = t("applications")
        conn.execute(sqldelete(a).where(a.c.id == app_id, a.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_register.application_deleted", entity_type="application",
                 entity_id=app_id, detail={})
    return {"ok": True}


@router.get("/applications/{app_id}/grants")
@_safe("grants by application")
def application_grants(app_id: str, status: str | None = Query(None),
                       q: str | None = Query(None, max_length=200),
                       user: Principal = Depends(require("access_register", "view")),
                       conn=Depends(get_conn)):
    _app(conn, user.tenant_id, app_id)
    if status:
        _one_of(status, reg.GRANT_STATUSES, "status")
    return _grants(conn, user.tenant_id, application_id=app_id,
                   statuses=(status,) if status else None, q=q if q and q.strip() else None)


@router.get("/people")
@_safe("people with access")
def people_with_access(user: Principal = Depends(require("access_register", "view")),
                       conn=Depends(get_conn)):
    """Everyone holding live access, with counts, for the by-person view. Accounts matched to
    nobody are counted separately: they are the orphans an access review flags."""
    rows = _grants(conn, user.tenant_id, statuses=reg.LIVE)
    people: dict[str, dict] = {}
    for r in rows:
        if not r["person_id"]:
            continue
        p = people.setdefault(r["person_id"], {
            "person_id": r["person_id"], "full_name": r["person_name"], "inactive": r["person_inactive"],
            "applications": set(), "live_grants": 0, "privileged": 0, "pending_revoke": 0})
        p["applications"].add(r["application_id"])
        p["live_grants"] += 1
        p["privileged"] += int(r["privileged"])
        p["pending_revoke"] += int(r["status"] == "PENDING_REVOKE")
    out = sorted(({**p, "applications": len(p["applications"])} for p in people.values()),
                 key=lambda p: (not p["inactive"], (p["full_name"] or "").lower()))
    return {"people": out, "unmatched": sum(1 for r in rows if not r["person_id"])}


@router.get("/people/{person_id}/grants")
@_safe("grants by person")
def person_grants(person_id: str, user: Principal = Depends(require("access_register", "view")),
                  conn=Depends(get_conn)):
    """Every application this person has (or had) access to: the leaver check."""
    person = _person(conn, user.tenant_id, person_id)
    rows = _grants(conn, user.tenant_id, person_id=person_id)
    live = [r for r in rows if r["status"] in reg.LIVE]
    return {"person": {**person, "inactive": reg.person_inactive(person)},
            "applications": len({r["application_id"] for r in live}),
            "live_grants": len(live), "grants": rows}


@router.get("/leavers")
@_safe("leavers")
def leavers(user: Principal = Depends(require("access_register", "view")), conn=Depends(get_conn)):
    return _leavers(conn, user.tenant_id)


# --------------------------------------------------------------- grants

@router.post("/grants", status_code=201)
@_safe("create grant")
def create_grant(body: GrantIn, user: Principal = Depends(require("access_register", "add"))):
    _one_of(body.privilege_level, reg.PRIVILEGE_LEVELS, "privilege_level")
    _one_of(body.access_type, reg.ACCESS_TYPES, "access_type")
    _one_of(body.mfa_status, reg.MFA_STATUSES, "mfa_status")
    email = (body.email or "").strip().lower() or None
    if email and not ar._EMAIL_RE.match(email):
        raise HTTPException(400, "that is not a valid email address")
    name = _clean(body.account_name) or email
    if not name:
        raise HTTPException(400, "give the account name (or an email) of the access")
    gid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        app = _app(conn, user.tenant_id, body.application_id, lock=True)
        if app["status"] != "ACTIVE":
            raise HTTPException(409, "this application is retired; reactivate it to record access")
        _ref_in_tenant(conn, user.tenant_id, "people", body.person_id, "person")
        if _live_name_taken(conn, user.tenant_id, app["id"], name):
            raise HTTPException(409, "this application already has a live access record for that account")
        person_id = body.person_id or _person_by_email(conn, user.tenant_id, email)
        vals = {"person_id": person_id, "account_name": name, "email": email,
                "role": _clean(body.role), "privilege_level": body.privilege_level,
                "access_type": body.access_type, "mfa_status": body.mfa_status,
                "last_login": body.last_login, "granted_at": body.granted_at,
                "expires_at": body.expires_at, "notes": _clean(body.notes)}
        conn.execute(insert(t("application_access_grants")).values(
            id=gid, tenant_id=user.tenant_id, application_id=app["id"], status="ACTIVE",
            source="MANUAL", created_by_user_id=user.user_id, updated_by_user_id=user.user_id,
            created_at=now, updated_at=now, **vals))
        reg.write_event(conn, user.tenant_id, gid, "CREATED", to_status="ACTIVE",
                        field_changes={k: [None, v] for k, v in vals.items() if v is not None},
                        actor_user_id=user.user_id)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_register.grant_created", entity_type="application_access_grant",
                 entity_id=gid, detail={"application_id": app["id"], "person_id": person_id})
    return {"id": gid, "person_id": person_id}


@router.get("/grants/{grant_id}")
@_safe("grant detail")
def grant_detail(grant_id: str, user: Principal = Depends(require("access_register", "view")),
                 conn=Depends(get_conn)):
    grant = _decorate_grants(conn, user.tenant_id, [_grant(conn, user.tenant_id, grant_id)])[0]
    ev, u = t("application_access_events"), t("users")
    events = [dict(r) for r in conn.execute(
        select(ev, func.coalesce(u.c.full_name, u.c.email).label("actor_name"))
        .select_from(ev.outerjoin(u, u.c.id == ev.c.actor_user_id))
        .where(ev.c.tenant_id == user.tenant_id, ev.c.grant_id == grant_id)
        .order_by(ev.c.created_at, ev.c.seq)).mappings()]
    link, e, c = t("application_access_review_links"), t("access_review_entries"), t("access_review_campaigns")
    reviews = [dict(r) for r in conn.execute(
        select(e.c.id.label("entry_id"), e.c.decision, e.c.decided_at, e.c.revocation_actioned_at,
               c.c.id.label("campaign_id"), c.c.name.label("campaign_name"), c.c.status.label("campaign_status"))
        .select_from(link.join(e, (e.c.id == link.c.entry_id) & (e.c.tenant_id == link.c.tenant_id))
                     .join(c, (c.c.id == e.c.campaign_id) & (c.c.tenant_id == e.c.tenant_id)))
        .where(link.c.tenant_id == user.tenant_id, link.c.grant_id == grant_id)
        .order_by(c.c.created_at.desc())).mappings()]
    return {**grant, "events": events, "reviews": reviews}


@router.patch("/grants/{grant_id}")
@_safe("update grant")
def update_grant(grant_id: str, body: GrantPatch,
                 user: Principal = Depends(require("access_register", "edit"))):
    sent = set(body.model_fields_set)
    for k, allowed in (("privilege_level", reg.PRIVILEGE_LEVELS), ("access_type", reg.ACCESS_TYPES),
                       ("mfa_status", reg.MFA_STATUSES)):
        if k in sent:
            _one_of(getattr(body, k), allowed, k)
    if "status" in sent:
        _one_of(body.status, ("ACTIVE", "PENDING_REVOKE"), "status (use revoke to mark it revoked)")
    status_changed = None
    with engine.begin() as conn:
        grant = _grant(conn, user.tenant_id, grant_id, lock=True)
        if grant["status"] == "REVOKED":
            raise HTTPException(409, "a revoked access record is history and cannot be edited; "
                                     "record new access instead")
        vals: dict = {}
        for k in sent & set(reg.GRANT_FIELDS):
            v = getattr(body, k)
            if k == "email":
                v = (v or "").strip().lower() or None
                if v and not ar._EMAIL_RE.match(v):
                    raise HTTPException(400, "that is not a valid email address")
            elif k == "account_name":
                v = _clean(v)
                if not v:
                    raise HTTPException(400, "the account name cannot be blank")
                if _live_name_taken(conn, user.tenant_id, grant["application_id"], v, grant_id):
                    raise HTTPException(409, "this application already has a live access record for that account")
            elif k == "person_id":
                v = v or None
                _ref_in_tenant(conn, user.tenant_id, "people", v, "person")
            elif k in ("role", "notes"):
                v = _clean(v)
            if (grant[k] or None) != (v or None):
                vals[k] = v
        if vals:
            g = t("application_access_grants")
            conn.execute(update(g).where(g.c.id == grant_id, g.c.tenant_id == user.tenant_id)
                         .values(**vals, updated_by_user_id=user.user_id, updated_at=now_iso()))
            reg.write_event(conn, user.tenant_id, grant_id, "UPDATED",
                            field_changes={k: [grant[k], v] for k, v in vals.items()},
                            actor_user_id=user.user_id, reason=_clean(body.reason))
        if "status" in sent and reg.set_status(conn, user.tenant_id, grant, body.status,
                                               actor_user_id=user.user_id, reason=_clean(body.reason)):
            status_changed = body.status
    if vals or status_changed:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="access_register.grant_updated", entity_type="application_access_grant",
                     entity_id=grant_id, detail={"application_id": grant["application_id"],
                                                 "fields": sorted(vals), "status": status_changed})
    return {"ok": True, "status": status_changed or grant["status"]}


@router.post("/grants/{grant_id}/revoke")
@_safe("revoke grant")
def revoke_grant(grant_id: str, body: RevokeIn,
                 user: Principal = Depends(require("access_register", "edit"))):
    reason = _clean(body.reason)
    if not reason:
        raise HTTPException(400, "say why and where the access was removed")
    with engine.begin() as conn:
        grant = _grant(conn, user.tenant_id, grant_id, lock=True)
        if grant["status"] == "REVOKED":
            raise HTTPException(409, "this access is already revoked")
        reg.set_status(conn, user.tenant_id, grant, "REVOKED", actor_user_id=user.user_id,
                       reason=reason, revoked_at=body.revoked_at)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_register.grant_revoked", entity_type="application_access_grant",
                 entity_id=grant_id, detail={"application_id": grant["application_id"]})
    return {"id": grant_id, "status": "REVOKED", "revoked_at": grant["revoked_at"]}


# --------------------------------------------------------------- import (reconcile)

@router.get("/import/template.xlsx")
@_safe("import template")
def import_template(user: Principal = Depends(require("access_register", "add"))):
    data = xlsx_io.build_template(reg.template_columns(), sheet_name="Access")
    return Response(data, media_type=XLSX_MIME,
                    headers={"Content-Disposition": attachment("access-register-template.xlsx")})


@router.post("/import/preview")
@_safe("import preview")
async def import_preview(application_id: str = Query(...), file: UploadFile = File(...),
                         user: Principal = Depends(require("access_register", "add"))):
    """What an import WOULD do against this application's register. Writes nothing."""
    raw = await _read_upload(file)
    with engine.connect() as conn:
        _app(conn, user.tenant_id, application_id)
        return _preview(conn, user.tenant_id, application_id, raw)


@router.post("/import", status_code=201)
@_safe("import")
async def import_apply(application_id: str = Query(...), file: UploadFile = File(...),
                       mark_missing: bool = Form(False),
                       user: Principal = Depends(require("access_register", "add"))):
    """Apply a reconcile. All or nothing: a file with any bad row is refused with the rows to
    fix. Changing existing records, or marking missing ones PENDING_REVOKE, also needs edit."""
    raw = await _read_upload(file)
    with engine.begin() as conn:
        app = _app(conn, user.tenant_id, application_id, lock=True)
        if app["status"] != "ACTIVE":
            raise HTTPException(409, "this application is retired; reactivate it to import access")
        result = _preview(conn, user.tenant_id, application_id, raw, lock=True)
        bad = [r for r in result["rows"] if r["error"]]
        if bad:
            shown = "; ".join(f"row {r['row']}: {r['error']}" for r in bad[:5])
            more = f" (and {len(bad) - 5} more)" if len(bad) > 5 else ""
            raise HTTPException(400, f"{len(bad)} row(s) have problems, so nothing was imported. "
                                     f"Fix them and import again. {shown}{more}")
        marking = [m for m in result["missing"] if m["proposed"]] if mark_missing else []
        if result["changed"] or marking:
            _also_require(user, "access_register", "edit")
        now = now_iso()
        g = t("application_access_grants")
        for r in result["rows"]:
            if r["action"] == "new":
                gid = str(uuid.uuid4())
                conn.execute(insert(g).values(
                    id=gid, tenant_id=user.tenant_id, application_id=application_id, status="ACTIVE",
                    source="IMPORT", created_by_user_id=user.user_id, updated_by_user_id=user.user_id,
                    created_at=now, updated_at=now,
                    **{k: r[k] for k in reg.GRANT_FIELDS}))
                reg.write_event(conn, user.tenant_id, gid, "CREATED", to_status="ACTIVE",
                                field_changes={k: [None, r[k]] for k in reg.GRANT_FIELDS if r[k] is not None},
                                actor_user_id=user.user_id, reason="Imported")
            elif r["action"] == "changed":
                vals = {k: v[1] for k, v in r["changes"].items()}
                conn.execute(update(g).where(g.c.id == r["grant_id"], g.c.tenant_id == user.tenant_id)
                             .values(**vals, updated_by_user_id=user.user_id, updated_at=now))
                reg.write_event(conn, user.tenant_id, r["grant_id"], "UPDATED",
                                field_changes=r["changes"], actor_user_id=user.user_id,
                                reason="Imported")
        existing = reg.live_grants(conn, user.tenant_id, application_id)
        by_id = {x["id"]: x for x in existing.values()}
        for m in marking:
            reg.set_status(conn, user.tenant_id, by_id[m["grant_id"]], "PENDING_REVOKE",
                           actor_user_id=user.user_id,
                           reason="Not in the imported account list")
        a = t("applications")
        conn.execute(update(a).where(a.c.id == application_id, a.c.tenant_id == user.tenant_id)
                     .values(updated_at=now))
    out = {"created": result["new"], "updated": result["changed"], "unchanged": result["unchanged"],
           "missing": len(result["missing"]), "marked_pending_revoke": len(marking),
           "matched": result["matched"]}
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_register.imported", entity_type="application",
                 entity_id=application_id, detail=out)
    return out


# --------------------------------------------------------------- reports

REPORT_COLUMNS = ("application", "account_name", "email", "person", "person_state", "role",
                  "privilege_level", "privileged", "access_type", "mfa_status", "last_login",
                  "granted_at", "expires_at", "status", "revoked_at", "source")


def _csv_cell(v) -> str:
    # A cell starting with one of these is run as a formula by Excel (CSV injection).
    v = "" if v is None else str(v)
    return "'" + v if v and v[0] in "=+-@\t\r" else v


def _report_rows(conn, tenant_id: str, application_id: str | None, person_id: str | None,
                 include_revoked: bool) -> tuple[str, list[dict]]:
    if application_id:
        scope = f"Application: {_app(conn, tenant_id, application_id)['name']}"
    elif person_id:
        scope = f"Person: {_person(conn, tenant_id, person_id)['full_name']}"
    else:
        scope = "All applications"
    rows = _grants(conn, tenant_id, application_id=application_id, person_id=person_id,
                   statuses=None if include_revoked else reg.LIVE)
    rows.sort(key=lambda r: ((r["application_name"] or "").lower(), r["account_name"].lower()))
    out = [{"application": r["application_name"], "account_name": r["account_name"],
            "email": r["email"], "person": r["person_name"],
            "person_state": ("inactive" if r["person_inactive"] else "active") if r["person_id"] else "no match",
            "role": r["role"], "privilege_level": reg.PRIVILEGE_LABELS[r["privilege_level"]],
            "privileged": "yes" if r["privileged"] else "no",
            "access_type": reg.ACCESS_TYPE_LABELS[r["access_type"]],
            "mfa_status": r["mfa_status"].lower(), "last_login": (r["last_login"] or "")[:10],
            "granted_at": (r["granted_at"] or "")[:10], "expires_at": (r["expires_at"] or "")[:10],
            "status": reg.STATUS_LABELS[r["status"]], "revoked_at": (r["revoked_at"] or "")[:10],
            "source": r["source"].lower()} for r in rows]
    return scope, out


def _report_log(user: Principal, fmt: str, application_id, person_id, n: int) -> None:
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_register.report_exported", entity_type="application",
                 entity_id=application_id,
                 detail={"format": fmt, "application_id": application_id, "person_id": person_id,
                         "rows": n})


@router.get("/report.csv")
@_safe("report csv")
def report_csv(application_id: str | None = Query(None), person_id: str | None = Query(None),
               include_revoked: bool = Query(False),
               user: Principal = Depends(require("access_register", "view")), conn=Depends(get_conn)):
    _scope, rows = _report_rows(conn, user.tenant_id, application_id, person_id, include_revoked)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(REPORT_COLUMNS)
    for r in rows:
        w.writerow([_csv_cell(r[c]) for c in REPORT_COLUMNS])
    _report_log(user, "csv", application_id, person_id, len(rows))
    # utf-8-sig: a BOM so Excel reads non-ASCII names correctly. Still UTF-8.
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(f"access-register-{today_iso()}.csv")})


def _md(v) -> str:
    v = "" if v is None else str(v)
    return v.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ") or "—"


@router.get("/report.pdf")
@_safe("report pdf")
def report_pdf(application_id: str | None = Query(None), person_id: str | None = Query(None),
               include_revoked: bool = Query(False),
               user: Principal = Depends(require("access_register", "view")), conn=Depends(get_conn)):
    from api.rendering import branding, render
    scope, rows = _report_rows(conn, user.tenant_id, application_id, person_id, include_revoked)
    today = today_iso()
    which = "all access records, revoked included" if include_revoked else "live access (active and pending revoke)"
    parts = [f"Generated {today}. {_md(scope)}. Showing {which}: {len(rows)} record(s).", ""]
    if not rows:
        parts.append("Nothing in scope.")
    else:
        parts += ["| Application | Account | Person | Role | Privilege | Type | MFA | Last login | "
                  "Granted | Expires | Status |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            account = r["account_name"] + (f" ({r['email']})" if r["email"] and r["email"] != r["account_name"] else "")
            person = r["person"] or "No matching person"
            if r["person_state"] == "inactive":
                person += " (inactive)"
            parts.append(
                f"| {_md(r['application'])} | {_md(account)} | {_md(person)} | {_md(r['role'])} | "
                f"{_md(r['privilege_level'])} | {_md(r['access_type'])} | {_md(r['mfa_status'])} | "
                f"{_md(r['last_login'])} | {_md(r['granted_at'])} | {_md(r['expires_at'])} | "
                f"{_md(r['status'] + (' ' + r['revoked_at'] if r['revoked_at'] else ''))} |")
    lh = branding.letterhead(conn, user.tenant_id)
    pdf, _engine = render.render_pdf(
        title="Access register", body_md="\n".join(parts), classification="CONFIDENTIAL",
        version_label=today, status="REPORT", org=lh["org"], logo_data_uri=lh["logo_data_uri"],
        logo_w=lh["width"], logo_h=lh["height"])
    _report_log(user, "pdf", application_id, person_id, len(rows))
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(f"access-register-{today}.pdf")})
