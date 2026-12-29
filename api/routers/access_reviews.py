"""Access review campaigns, CSV first (#32).

A campaign holds one or more sources (an account list exported from a system, uploaded as CSV
or xlsx and kept in the file vault). Each account becomes an entry, matched to People by email
and auto-flagged (api/domain/access_reviews.py). A reviewer decides each entry; every decision
is a new row in the append-only `access_review_decisions`, and the entry's decision columns
mirror the latest one.

Rules (the project owner, 17 Dec 2026, and docs/plans/32-plan.md):

* Anyone holding access_reviews.edit decides any entry. No per-source or per-entry reviewers.
* REVOKE is only recorded. Once the access is removed in the source system the entry is marked
  actioned with a note. No follow-up task is created. An actioned entry's decision is frozen.
  [1.6.0 #85] Except for entries built from the access register (Decision 8, 29 Dec 2026): their
  grant follows the decision (REVOKE -> PENDING_REVOKE, actioned -> REVOKED, a REVOKE changed
  before it is actioned -> ACTIVE). CSV / xlsx entries are unchanged.
* Status: DRAFT -> IN_PROGRESS -> PENDING_ACTIONS (un-actioned revokes remain) or COMPLETED.
  PENDING_ACTIONS becomes COMPLETED when the last revoke is actioned. DRAFT and IN_PROGRESS can
  be CANCELLED. Completing is blocked while any entry is PENDING or ESCALATE; DEFER is allowed.
* The evidence pack downloads as PDF and DOCX, and can be stored as a GENERATED document.

Every query filters on the caller's tenant: RLS is the backstop, not the only check.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Optional

from fastapi import (APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query,
                     UploadFile, status as http_status)
from fastapi.responses import FileResponse, Response
from pydantic import Field
from sqlalchemy import case, delete as sqldelete, func, insert, or_, select, update

from api.core import activity, storage, webhooks
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import MODULE_LABELS, load_permissions, require
from api.core.util import IsoDate, StrictModel, now_iso
from api.domain import access_register as reg
from api.domain import access_reviews as ar
from api.domain import email_outbox
from api.rendering import branding, docx_export, render
from api.rendering.html_sanitize import sanitize_document_html
from api.rendering import xlsx_io

router = APIRouter(prefix="/access-reviews", tags=["access-reviews"])

DECISIONS = ("APPROVED", "REVOKE", "DEFER", "ESCALATE")
#: Decisions that must say why. An approval may stand on its own.
NOTE_REQUIRED = ("REVOKE", "DEFER", "ESCALATE")
OPEN_FOR_IMPORT = ("DRAFT", "IN_PROGRESS")
EDITABLE = ("DRAFT", "IN_PROGRESS")
CLOSED = ("PENDING_ACTIONS", "COMPLETED")
MAX_FILE_BYTES = 2 * 1024 * 1024
PACK_CLASSIFICATION = "CONFIDENTIAL"
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


# --------------------------------------------------------------- helpers

def _also_require(user: Principal, module: str, action: str) -> None:
    """A second permission on top of the route's own `require()` dependency."""
    if (module, action) not in load_permissions(user):
        raise HTTPException(
            http_status.HTTP_403_FORBIDDEN,
            f"You do not have permission to {action} {MODULE_LABELS.get(module, module)}.")


def _campaign(conn, tenant_id: str, campaign_id: str, *, lock: bool = False) -> dict:
    c = t("access_review_campaigns")
    stmt = select(c).where(c.c.id == campaign_id, c.c.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "access review not found")
    return dict(row)


def _entry(conn, tenant_id: str, campaign_id: str, entry_id: str, *, lock: bool = False) -> dict:
    e = t("access_review_entries")
    stmt = select(e).where(e.c.id == entry_id, e.c.campaign_id == campaign_id,
                           e.c.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "entry not found in this access review")
    return dict(row)


def _person_in_tenant(conn, tenant_id: str, person_id: str | None) -> None:
    if not person_id:
        return
    p = t("people")
    if conn.execute(select(p.c.id).where(p.c.id == person_id, p.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, "owner not found in this organisation")


def _actor_person(conn, user: Principal) -> str:
    """The people row that records this caller's decisions (decided_by_person_id is a FK).

    The login's linked person; else an unlinked person with the login's email is linked; else
    one is created with the fields signup sets. Same rule as db/migrations/43, so a member
    added before that migration can still decide.
    """
    if not user.user_id:
        raise HTTPException(403, "an API token needs a linked login to record access review decisions")
    p, u = t("people"), t("users")
    pid = conn.execute(select(p.c.id).where(p.c.tenant_id == user.tenant_id,
                                            p.c.user_id == user.user_id)).scalar()
    if pid:
        return pid
    login = conn.execute(select(u.c.email, u.c.full_name).where(u.c.id == user.user_id)
                         ).mappings().first()
    if login is None:
        raise HTTPException(403, "your login could not be found")
    email = (login["email"] or "").strip().lower()
    match = conn.execute(select(p.c.id, p.c.user_id).where(
        p.c.tenant_id == user.tenant_id, func.lower(p.c.email) == email)).mappings().first()
    if match is not None:
        if match["user_id"]:
            raise HTTPException(409, "your email belongs to another person in People; ask an "
                                     "administrator to link your login before deciding")
        conn.execute(update(p).where(p.c.id == match["id"]).values(user_id=user.user_id,
                                                                     updated_at=now_iso()))
        return match["id"]
    pid = str(uuid.uuid4())
    conn.execute(insert(p).values(id=pid, tenant_id=user.tenant_id, user_id=user.user_id,
                                  full_name=login["full_name"] or email, email=email,
                                  state="ACTIVE", source="MANUAL"))
    return pid


def _person_names(conn, ids) -> dict[str, str]:
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    p = t("people")
    return {r["id"]: r["full_name"] for r in conn.execute(
        select(p.c.id, p.c.full_name).where(p.c.id.in_(ids))).mappings()}


def _counts(conn, tenant_id: str, campaign_ids: list[str]) -> dict[str, dict]:
    """Per-campaign entry counts in one grouped query."""
    if not campaign_ids:
        return {}
    e = t("access_review_entries")
    rows = conn.execute(
        select(e.c.campaign_id,
               func.count().label("total"),
               func.count().filter(e.c.decision == "PENDING").label("pending"),
               func.count().filter(e.c.decision == "APPROVED").label("approved"),
               func.count().filter(e.c.decision == "REVOKE").label("revoke"),
               func.count().filter(e.c.decision == "DEFER").label("defer"),
               func.count().filter(e.c.decision == "ESCALATE").label("escalate"),
               func.count().filter((e.c.decision == "REVOKE")
                                   & e.c.revocation_actioned_at.is_(None)).label("revoke_open"),
               func.count().filter(e.c.flag_count > 0).label("flagged"),
               func.count().filter(e.c.person_id.is_(None)).label("unmatched"))
        .where(e.c.tenant_id == tenant_id, e.c.campaign_id.in_(campaign_ids))
        .group_by(e.c.campaign_id)).mappings()
    out = {r["campaign_id"]: {k: r[k] for k in r.keys() if k != "campaign_id"} for r in rows}
    empty = dict.fromkeys(("total", "pending", "approved", "revoke", "defer", "escalate",
                           "revoke_open", "flagged", "unmatched"), 0)
    return {cid: {**empty, **out.get(cid, {})} for cid in campaign_ids}


def _sources(conn, tenant_id: str, campaign_id: str) -> list[dict]:
    s, f, e = t("access_review_sources"), t("files"), t("access_review_entries")
    n = (select(func.count()).where(e.c.source_id == s.c.id).correlate(s).scalar_subquery())
    return [dict(r) for r in conn.execute(
        select(s.c.id, s.c.name, s.c.imported_at, s.c.created_at, s.c.source_file_id,
               s.c.connector_ref, f.c.original_name.label("file_name"), f.c.sha256,
               f.c.size_bytes, n.label("entry_count"))
        .select_from(s.outerjoin(f, f.c.id == s.c.source_file_id))
        .where(s.c.tenant_id == tenant_id, s.c.campaign_id == campaign_id)
        .order_by(s.c.created_at, s.c.id)).mappings()]


def _flags_for(conn, entry_ids: list[str]) -> dict[str, list[dict]]:
    if not entry_ids:
        return {}
    fl = t("access_review_entry_flags")
    out: dict[str, list[dict]] = {}
    for r in conn.execute(select(fl.c.entry_id, fl.c.code, fl.c.reason)
                          .where(fl.c.entry_id.in_(entry_ids)).order_by(fl.c.code)).mappings():
        out.setdefault(r["entry_id"], []).append(
            {"code": r["code"], "label": ar.FLAG_LABELS.get(r["code"], r["code"]),
             "reason": r["reason"]})
    return out


def _entries(conn, tenant_id: str, campaign_id: str, filters: dict | None = None) -> list[dict]:
    e, p, s = t("access_review_entries"), t("people"), t("access_review_sources")
    f = filters or {}
    stmt = (select(e, p.c.full_name.label("person_name"), s.c.name.label("source_name"))
            .select_from(e.outerjoin(p, p.c.id == e.c.person_id).join(s, s.c.id == e.c.source_id))
            .where(e.c.tenant_id == tenant_id, e.c.campaign_id == campaign_id))
    if f.get("status"):
        stmt = stmt.where(e.c.decision == f["status"])
    if f.get("flagged"):
        stmt = stmt.where(e.c.flag_count > 0)
    if f.get("unmatched"):
        stmt = stmt.where(e.c.person_id.is_(None))
    if f.get("to_action"):
        stmt = stmt.where(e.c.decision == "REVOKE", e.c.revocation_actioned_at.is_(None))
    if f.get("source_id"):
        stmt = stmt.where(e.c.source_id == f["source_id"])
    if f.get("q"):
        needle = f"%{f['q'].strip().lower()}%"
        stmt = stmt.where(or_(func.lower(func.coalesce(e.c.email, "")).like(needle),
                              func.lower(func.coalesce(e.c.account_name, "")).like(needle),
                              func.lower(func.coalesce(p.c.full_name, "")).like(needle)))
    # Pending first, then unmatched accounts, then the most-flagged (the issue's sort order).
    stmt = stmt.order_by(case((e.c.decision == "PENDING", 0), else_=1),
                         case((e.c.person_id.is_(None), 0), else_=1),
                         e.c.flag_count.desc(),
                         func.lower(func.coalesce(e.c.email, e.c.account_name)), e.c.id)
    rows = [dict(r) for r in conn.execute(stmt).mappings()]
    flags = _flags_for(conn, [r["id"] for r in rows])
    names = _person_names(conn, [r["decided_by_person_id"] for r in rows]
                          + [r["revocation_actioned_by_person_id"] for r in rows])
    for r in rows:
        r["flags"] = flags.get(r["id"], [])
        r["decided_by_name"] = names.get(r["decided_by_person_id"])
        r["actioned_by_name"] = names.get(r["revocation_actioned_by_person_id"])
    return rows


def _history(conn, tenant_id: str, entry_ids: list[str]) -> list[dict]:
    if not entry_ids:
        return []
    d, p = t("access_review_decisions"), t("people")
    return [dict(r) for r in conn.execute(
        select(d.c.id, d.c.entry_id, d.c.decision, d.c.note, d.c.decided_at, d.c.seq,
               d.c.decided_by_person_id, p.c.full_name.label("decided_by_name"))
        .select_from(d.outerjoin(p, p.c.id == d.c.decided_by_person_id))
        .where(d.c.tenant_id == tenant_id, d.c.entry_id.in_(entry_ids))
        .order_by(d.c.decided_at, d.c.seq)).mappings()]


def _document_info(conn, tenant_id: str, document_id: str | None) -> dict | None:
    if not document_id:
        return None
    d, dv = t("documents"), t("document_versions")
    row = conn.execute(
        select(d.c.id, d.c.title, dv.c.id.label("version_id"), dv.c.version_label,
               dv.c.published_at)
        .select_from(d.outerjoin(dv, dv.c.id == d.c.current_published_version_id))
        .where(d.c.id == document_id, d.c.tenant_id == tenant_id)).mappings().first()
    return dict(row) if row else None


def _detail(conn, tenant_id: str, camp: dict) -> dict:
    counts = _counts(conn, tenant_id, [camp["id"]])[camp["id"]]
    names = _person_names(conn, [camp["owner_person_id"]])
    return {**camp, "owner_name": names.get(camp["owner_person_id"]), "counts": counts,
            "sources": _sources(conn, tenant_id, camp["id"]),
            "document": _document_info(conn, tenant_id, camp["document_id"])}


def _clean(text: str | None) -> str | None:
    text = (text or "").strip()
    return text or None


def _close_if_actioned(conn, user: Principal, camp: dict) -> str:
    """PENDING_ACTIONS -> COMPLETED once no revoke is left to action. Returns the status."""
    if camp["status"] != "PENDING_ACTIONS":
        return camp["status"]
    if _counts(conn, user.tenant_id, [camp["id"]])[camp["id"]]["revoke_open"]:
        return camp["status"]
    now = now_iso()
    c = t("access_review_campaigns")
    conn.execute(update(c).where(c.c.id == camp["id"], c.c.tenant_id == user.tenant_id)
                 .values(status="COMPLETED", completed_at=now, updated_at=now))
    webhooks.emit(conn, tenant_id=user.tenant_id, event_type="access_review.completed",
                  data={"campaign_id": camp["id"], "name": camp["name"], "status": "COMPLETED"})
    return "COMPLETED"


async def _read_upload(file: UploadFile) -> bytes:
    raw = await file.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise HTTPException(413, "that file is larger than 2 MB; split it into several sources")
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
        return ar.parse_accounts(conn, tenant_id, headers, rows)
    except ar.FileError as e:
        raise HTTPException(400, str(e)) from e


# --------------------------------------------------------------- models

class CampaignIn(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    due_at: IsoDate = None
    owner_person_id: Optional[str] = None


class CampaignPatch(StrictModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    due_at: IsoDate = None
    owner_person_id: Optional[str] = None


class DecideIn(StrictModel):
    decision: str
    note: Optional[str] = Field(default=None, max_length=2000)


class ActionedIn(StrictModel):
    note: str = Field(min_length=1, max_length=2000)


class FromRegisterIn(StrictModel):                                  # [1.6.0 #85]
    #: Application ids, or "all" for every ACTIVE application.
    application_ids: list[str] | str


# --------------------------------------------------------------- campaigns

@router.get("")
def list_campaigns(user: Principal = Depends(require("access_reviews", "view")),
                   conn=Depends(get_conn)):
    c = t("access_review_campaigns")
    rows = [dict(r) for r in conn.execute(
        select(c).where(c.c.tenant_id == user.tenant_id)
        .order_by(case((c.c.status.in_(("IN_PROGRESS", "PENDING_ACTIONS")), 0),
                       (c.c.status == "DRAFT", 1), else_=2),
                  c.c.created_at.desc(), c.c.id)).mappings()]
    ids = [r["id"] for r in rows]
    counts = _counts(conn, user.tenant_id, ids)
    s = t("access_review_sources")
    nsrc = dict(conn.execute(select(s.c.campaign_id, func.count()).where(
        s.c.tenant_id == user.tenant_id, s.c.campaign_id.in_(ids or [""]))
        .group_by(s.c.campaign_id)).all())
    names = _person_names(conn, [r["owner_person_id"] for r in rows])
    year = dt.date.today().isoformat()[:4]
    live = ("IN_PROGRESS", "PENDING_ACTIONS")
    summary = {
        "open_campaigns": sum(1 for r in rows if r["status"] in live),
        "awaiting_decision": sum(counts[r["id"]]["pending"] for r in rows if r["status"] == "IN_PROGRESS"),
        "revoke_to_action": sum(counts[r["id"]]["revoke_open"] for r in rows if r["status"] in live),
        "completed_this_year": sum(1 for r in rows if r["status"] == "COMPLETED"
                                   and (r["completed_at"] or "")[:4] == year),
    }
    return {"summary": summary, "campaigns": [
        {**r, "owner_name": names.get(r["owner_person_id"]), "counts": counts[r["id"]],
         "source_count": nsrc.get(r["id"], 0)} for r in rows]}


@router.post("", status_code=201)
def create_campaign(body: CampaignIn, user: Principal = Depends(require("access_reviews", "add"))):
    if not body.name.strip():
        raise HTTPException(400, "a campaign needs a name")
    cid, now = str(uuid.uuid4()), now_iso()
    try:
        with engine.begin() as conn:
            _person_in_tenant(conn, user.tenant_id, body.owner_person_id)
            conn.execute(insert(t("access_review_campaigns")).values(
                id=cid, tenant_id=user.tenant_id, name=body.name.strip(),
                description=_clean(body.description), due_at=body.due_at,
                owner_person_id=body.owner_person_id or None, status="DRAFT",
                created_at=now, updated_at=now))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review create failed: {e}")
        raise HTTPException(500, "could not create the access review — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.created", entity_type="access_review_campaign",
                 entity_id=cid, detail={"name": body.name.strip()})
    return {"id": cid, "status": "DRAFT"}


@router.get("/import/template.csv")
def import_template(user: Principal = Depends(require("access_reviews", "view"))):
    return Response(ar.template_csv(), media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="access-review-template.csv"'})


@router.get("/{campaign_id}")
def campaign_detail(campaign_id: str, user: Principal = Depends(require("access_reviews", "view")),
                    conn=Depends(get_conn)):
    return _detail(conn, user.tenant_id, _campaign(conn, user.tenant_id, campaign_id))


@router.patch("/{campaign_id}")
def update_campaign(campaign_id: str, body: CampaignPatch,
                    user: Principal = Depends(require("access_reviews", "edit"))):
    sent = body.model_fields_set
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] not in EDITABLE:
                raise HTTPException(409, "a closed or cancelled access review cannot be edited")
            vals: dict = {}
            if "name" in sent:
                if not (body.name or "").strip():
                    raise HTTPException(400, "a campaign needs a name")
                vals["name"] = body.name.strip()
            if "description" in sent:
                vals["description"] = _clean(body.description)
            if "due_at" in sent:
                vals["due_at"] = body.due_at
            if "owner_person_id" in sent:
                _person_in_tenant(conn, user.tenant_id, body.owner_person_id)
                vals["owner_person_id"] = body.owner_person_id or None
            if vals:
                c = t("access_review_campaigns")
                conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                             .values(**vals, updated_at=now_iso()))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review update failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not save the access review — try again")
    if vals:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="access_review.updated", entity_type="access_review_campaign",
                     entity_id=campaign_id, detail={"fields": sorted(vals)})
    return {"ok": True}


@router.delete("/{campaign_id}")
def delete_campaign(campaign_id: str, user: Principal = Depends(require("access_reviews", "delete"))):
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] != "DRAFT":
                raise HTTPException(409, "only a draft access review can be deleted; cancel it instead")
            keys = _drop_campaign_rows(conn, user.tenant_id, campaign_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review delete failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not delete the access review — try again")
    for k in keys:
        storage.delete(k)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.deleted", entity_type="access_review_campaign",
                 entity_id=campaign_id, detail={"name": camp["name"]})
    return {"ok": True}


def _drop_campaign_rows(conn, tenant_id: str, campaign_id: str, source_id: str | None = None) -> list[str]:
    """Delete a draft campaign (or one of its sources) and the uploaded files. Returns the
    vault keys to remove once the transaction has committed."""
    s, f = t("access_review_sources"), t("files")
    q = select(s.c.id, s.c.source_file_id).where(s.c.tenant_id == tenant_id,
                                                 s.c.campaign_id == campaign_id)
    if source_id:
        q = q.where(s.c.id == source_id)
    srcs = conn.execute(q).mappings().all()
    file_ids = [r["source_file_id"] for r in srcs if r["source_file_id"]]
    keys = list(conn.execute(select(f.c.storage_key).where(
        f.c.tenant_id == tenant_id, f.c.id.in_(file_ids or [""]))).scalars())
    if source_id:
        conn.execute(sqldelete(s).where(s.c.id == source_id, s.c.tenant_id == tenant_id))
    else:
        c = t("access_review_campaigns")
        conn.execute(sqldelete(c).where(c.c.id == campaign_id, c.c.tenant_id == tenant_id))
    if file_ids:
        conn.execute(sqldelete(f).where(f.c.tenant_id == tenant_id, f.c.id.in_(file_ids)))
    return keys


@router.post("/{campaign_id}/start")
def start_campaign(campaign_id: str, background: BackgroundTasks,
                   user: Principal = Depends(require("access_reviews", "edit"))):
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] != "DRAFT":
                raise HTTPException(409, "only a draft access review can be started")
            total = _counts(conn, user.tenant_id, [campaign_id])[campaign_id]["total"]
            if not total:
                raise HTTPException(409, "import at least one account list before starting")
            now = now_iso()
            c = t("access_review_campaigns")
            conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                         .values(status="IN_PROGRESS", started_at=now, updated_at=now))
            queued = ar.queue_started_mail(conn, user.tenant_id, camp, total)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review start failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not start the access review — try again")
    if queued:
        background.add_task(email_outbox.dispatch_pending)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.started", entity_type="access_review_campaign",
                 entity_id=campaign_id, detail={"entries": total})
    return {"status": "IN_PROGRESS", "entries": total}


@router.post("/{campaign_id}/complete")
def complete_campaign(campaign_id: str, user: Principal = Depends(require("access_reviews", "edit"))):
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] != "IN_PROGRESS":
                raise HTTPException(409, "only an access review in progress can be completed")
            n = _counts(conn, user.tenant_id, [campaign_id])[campaign_id]
            if n["pending"] or n["escalate"]:
                parts = []
                if n["pending"]:
                    parts.append(f"{n['pending']} account(s) still have no decision")
                if n["escalate"]:
                    parts.append(f"{n['escalate']} escalated account(s) still need a final "
                                 f"decision")
                raise HTTPException(409, "cannot complete yet: " + " and ".join(parts)
                                    + ". Decide them, or defer the ones that can wait.")
            now = now_iso()
            new_status = "PENDING_ACTIONS" if n["revoke_open"] else "COMPLETED"
            c = t("access_review_campaigns")
            conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                         .values(status=new_status, updated_at=now,
                                 completed_at=now if new_status == "COMPLETED" else None))
            if new_status == "COMPLETED":
                webhooks.emit(conn, tenant_id=user.tenant_id, event_type="access_review.completed",
                              data={"campaign_id": campaign_id, "name": camp["name"],
                                    "status": "COMPLETED"})
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review complete failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not complete the access review — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.completed", entity_type="access_review_campaign",
                 entity_id=campaign_id, detail={"status": new_status, **{
                     k: n[k] for k in ("approved", "revoke", "defer", "revoke_open")}})
    return {"status": new_status, "revoke_to_action": n["revoke_open"]}


@router.post("/{campaign_id}/cancel")
def cancel_campaign(campaign_id: str, user: Principal = Depends(require("access_reviews", "edit"))):
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] not in EDITABLE:
                raise HTTPException(409, "only a draft or in-progress access review can be cancelled")
            c = t("access_review_campaigns")
            conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                         .values(status="CANCELLED", updated_at=now_iso()))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review cancel failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not cancel the access review — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.cancelled", entity_type="access_review_campaign",
                 entity_id=campaign_id, detail={"from": camp["status"]})
    return {"status": "CANCELLED"}


# --------------------------------------------------------------- sources (CSV import)

@router.post("/{campaign_id}/sources/preview")
async def preview_source(campaign_id: str, file: UploadFile = File(...),
                         user: Principal = Depends(require("access_reviews", "edit"))):
    """What an import WOULD do: every row with its match, flags or error. Writes nothing."""
    raw = await _read_upload(file)
    with engine.connect() as conn:
        camp = _campaign(conn, user.tenant_id, campaign_id)
        if camp["status"] not in OPEN_FOR_IMPORT:
            raise HTTPException(409, "accounts can only be imported into a draft or in-progress review")
        result = _parse_file(conn, user.tenant_id, raw)
    for r in result["rows"]:
        r["flags"] = [{"code": c, "label": ar.FLAG_LABELS[c], "reason": why} for c, why in r["flags"]]
    return result


@router.post("/{campaign_id}/sources", status_code=201)
async def import_source(campaign_id: str, file: UploadFile = File(...),
                        name: str = Form(..., min_length=1, max_length=120),
                        user: Principal = Depends(require("access_reviews", "edit"))):
    """Import one account list. All or nothing: a file with any bad row is refused with the
    list of rows to fix, because a partly imported list would make the review incomplete."""
    if not name.strip():
        raise HTTPException(400, "give the source a name, e.g. the system the accounts come from")
    raw = await _read_upload(file)
    sid, file_id, now = str(uuid.uuid4()), str(uuid.uuid4()), now_iso()
    key = None
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] not in OPEN_FOR_IMPORT:
                raise HTTPException(409, "accounts can only be imported into a draft or in-progress review")
            result = _parse_file(conn, user.tenant_id, raw)
            bad = [r for r in result["rows"] if r["error"]]
            if bad:
                shown = "; ".join(f"row {r['row']}: {r['error']}" for r in bad[:5])
                more = f" (and {len(bad) - 5} more)" if len(bad) > 5 else ""
                raise HTTPException(400, f"{len(bad)} row(s) have problems, so nothing was "
                                         f"imported. Fix them and import again. {shown}{more}")
            fname = (file.filename or "accounts.csv")[:200]
            key, sha, size = storage.save(user.tenant_id, raw, fname)
            m = t("tenant_members")
            member_id = conn.execute(select(m.c.id).where(
                m.c.tenant_id == user.tenant_id, m.c.user_id == user.user_id)).scalar() \
                if user.user_id else None
            conn.execute(insert(t("files")).values(
                id=file_id, tenant_id=user.tenant_id, storage_key=key, original_name=fname,
                mime_type="text/csv" if fname.lower().endswith(".csv") or not raw.startswith(b"PK")
                else XLSX_MIME,
                size_bytes=size, sha256=sha, uploaded_by_member_id=member_id, created_at=now))
            conn.execute(insert(t("access_review_sources")).values(
                id=sid, tenant_id=user.tenant_id, campaign_id=campaign_id, name=name.strip(),
                source_file_id=file_id, imported_at=now, created_at=now))
            entries, flags = [], []
            for r in result["rows"]:
                eid = str(uuid.uuid4())
                entries.append({
                    "id": eid, "tenant_id": user.tenant_id, "campaign_id": campaign_id,
                    "source_id": sid, "person_id": r["person_id"], "email": r["email"],
                    "account_name": r["account_name"], "roles": r["roles"],
                    "is_admin": r["is_admin"], "mfa_status": r["mfa_status"],
                    "account_type": r["account_type"], "last_login": r["last_login"],
                    "decision": "PENDING", "created_at": now, "updated_at": now})
                flags += [{"tenant_id": user.tenant_id, "entry_id": eid, "code": c, "reason": why}
                          for c, why in r["flags"]]
            conn.execute(insert(t("access_review_entries")), entries)
            if flags:
                conn.execute(insert(t("access_review_entry_flags")), flags)
            c = t("access_review_campaigns")
            conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                         .values(updated_at=now))
    except HTTPException:
        if key:
            storage.delete(key)
        raise
    except Exception as e:
        if key:
            storage.delete(key)
        logger.error(f"access review import failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not import that file — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.source_imported", entity_type="access_review_campaign",
                 entity_id=campaign_id,
                 detail={"source_id": sid, "source": name.strip(), "entries": result["valid"],
                         "matched": result["matched"], "flagged": result["flagged"]})
    return {"source_id": sid, "created": result["valid"], "matched": result["matched"],
            "flagged": result["flagged"]}


# [1.6.0 #85] A source per application, built from its ACTIVE grants instead of an uploaded file.
@router.post("/{campaign_id}/sources/from-register", status_code=201)
def import_from_register(campaign_id: str, body: FromRegisterIn,
                         user: Principal = Depends(require("access_reviews", "edit"))):
    _also_require(user, "access_register", "view")
    if (isinstance(body.application_ids, str) and body.application_ids != "all") \
            or not body.application_ids or len(body.application_ids) > 500:
        raise HTTPException(400, 'application_ids must be a list of ids (up to 500) or "all"')
    every = body.application_ids == "all"
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] not in OPEN_FOR_IMPORT:
                raise HTTPException(409, "accounts can only be imported into a draft or in-progress review")
            a, g, s = t("applications"), t("application_access_grants"), t("access_review_sources")
            q = select(a.c.id, a.c.name, a.c.status).where(a.c.tenant_id == user.tenant_id)
            q = q.where(a.c.status == "ACTIVE") if every else q.where(a.c.id.in_(list(body.application_ids)))
            apps = {r["id"]: dict(r) for r in conn.execute(q.order_by(func.lower(a.c.name))).mappings()}
            if not every:
                if missing := [i for i in body.application_ids if i not in apps]:
                    raise HTTPException(404, f"{len(missing)} application(s) not found in the access register")
                if retired := [x["name"] for x in apps.values() if x["status"] != "ACTIVE"]:
                    raise HTTPException(409, f"retired applications cannot be reviewed: {', '.join(retired)}")
            have = {r[0] for r in conn.execute(select(s.c.connector_ref).where(
                s.c.tenant_id == user.tenant_id, s.c.campaign_id == campaign_id,
                s.c.connector_ref.in_([f"{reg.REF_PREFIX}{i}" for i in apps] or [""])))}
            if have and not every:
                raise HTTPException(409, "this review already holds the register accounts of "
                                         f"{len(have)} of those application(s)")
            grants: dict[str, list[dict]] = {}
            for r in conn.execute(select(g).where(
                    g.c.tenant_id == user.tenant_id, g.c.status == "ACTIVE",
                    g.c.application_id.in_([i for i in apps if f"{reg.REF_PREFIX}{i}" not in have] or [""]))
                    .order_by(func.lower(g.c.account_name), g.c.id)).mappings():
                grants.setdefault(r["application_id"], []).append(dict(r))
            if not grants:
                raise HTTPException(409, "no active access in the register to review for "
                                         + ("those applications" if not every else "any application not already in this review"))
            now = now_iso()
            sources, entries, flags, links = [], [], [], []
            for app_id, rows in grants.items():
                sid = str(uuid.uuid4())
                sources.append({"id": sid, "tenant_id": user.tenant_id, "campaign_id": campaign_id,
                                "name": apps[app_id]["name"][:120], "source_file_id": None,
                                "connector_ref": f"{reg.REF_PREFIX}{app_id}", "imported_at": now,
                                "created_at": now})
                for en in reg.entries_from_grants(conn, user.tenant_id, rows):
                    eid = str(uuid.uuid4())
                    entries.append({
                        "id": eid, "tenant_id": user.tenant_id, "campaign_id": campaign_id,
                        "source_id": sid, "person_id": en["person_id"], "email": en["email"],
                        "account_name": en["account_name"], "roles": en["roles"],
                        "is_admin": en["is_admin"], "mfa_status": en["mfa_status"],
                        "account_type": en["account_type"], "last_login": en["last_login"],
                        "decision": "PENDING", "created_at": now, "updated_at": now})
                    flags += [{"tenant_id": user.tenant_id, "entry_id": eid, "code": c, "reason": why}
                              for c, why in en["flags"]]
                    links.append({"tenant_id": user.tenant_id, "entry_id": eid,
                                  "grant_id": en["grant_id"], "created_at": now})
            conn.execute(insert(s), sources)
            conn.execute(insert(t("access_review_entries")), entries)
            if flags:
                conn.execute(insert(t("access_review_entry_flags")), flags)
            conn.execute(insert(t("application_access_review_links")), links)
            c = t("access_review_campaigns")
            conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                         .values(updated_at=now))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review from-register import failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not add the register accounts — try again")
    out = {"sources": len(sources), "created": len(entries),
           "matched": sum(1 for x in entries if x["person_id"]),
           "flagged": len({f["entry_id"] for f in flags}), "skipped_applications": len(have)}
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.source_imported", entity_type="access_review_campaign",
                 entity_id=campaign_id,
                 detail={"from": "access_register", "source_ids": [x["id"] for x in sources],
                         "application_ids": sorted(grants), "entries": out["created"],
                         "matched": out["matched"], "flagged": out["flagged"]})
    return out


@router.delete("/{campaign_id}/sources/{source_id}")
def remove_source(campaign_id: str, source_id: str,
                  user: Principal = Depends(require("access_reviews", "edit"))):
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] != "DRAFT":
                raise HTTPException(409, "a source can only be removed while the review is a draft")
            s = t("access_review_sources")
            src = conn.execute(select(s.c.name).where(
                s.c.id == source_id, s.c.campaign_id == campaign_id,
                s.c.tenant_id == user.tenant_id)).scalar()
            if src is None:
                raise HTTPException(404, "source not found in this access review")
            keys = _drop_campaign_rows(conn, user.tenant_id, campaign_id, source_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review source remove failed for {source_id}: {e}")
        raise HTTPException(500, "could not remove that source — try again")
    for k in keys:
        storage.delete(k)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.source_removed", entity_type="access_review_campaign",
                 entity_id=campaign_id, detail={"source_id": source_id, "source": src})
    return {"ok": True}


@router.get("/{campaign_id}/sources/{source_id}/file")
def source_file(campaign_id: str, source_id: str,
                user: Principal = Depends(require("access_reviews", "view")),
                conn=Depends(get_conn)):
    _campaign(conn, user.tenant_id, campaign_id)
    s, f = t("access_review_sources"), t("files")
    row = conn.execute(select(f.c.storage_key, f.c.original_name, f.c.mime_type)
                       .join(s, s.c.source_file_id == f.c.id)
                       .where(s.c.id == source_id, s.c.campaign_id == campaign_id,
                              s.c.tenant_id == user.tenant_id, f.c.tenant_id == user.tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "file not found")
    path = storage.path_for(row["storage_key"])
    if not path.exists():
        raise HTTPException(404, "the uploaded file is missing from the vault")
    return FileResponse(path, media_type=row["mime_type"] or "text/csv",
                        filename=row["original_name"])


# --------------------------------------------------------------- entries and decisions

@router.get("/{campaign_id}/entries")
def list_entries(campaign_id: str, status: str | None = Query(None),
                 flagged: bool = Query(False), unmatched: bool = Query(False),
                 to_action: bool = Query(False), source_id: str | None = Query(None),
                 q: str | None = Query(None, max_length=200),
                 user: Principal = Depends(require("access_reviews", "view")),
                 conn=Depends(get_conn)):
    _campaign(conn, user.tenant_id, campaign_id)
    if status and status not in ("PENDING",) + DECISIONS:
        raise HTTPException(400, f"status must be one of: PENDING, {', '.join(DECISIONS)}")
    return _entries(conn, user.tenant_id, campaign_id, {
        "status": status, "flagged": flagged, "unmatched": unmatched, "to_action": to_action,
        "source_id": source_id, "q": q if q and q.strip() else None})


@router.get("/{campaign_id}/entries/{entry_id}/history")
def entry_history(campaign_id: str, entry_id: str,
                  user: Principal = Depends(require("access_reviews", "view")),
                  conn=Depends(get_conn)):
    _entry(conn, user.tenant_id, campaign_id, entry_id)
    return _history(conn, user.tenant_id, [entry_id])


@router.post("/{campaign_id}/entries/{entry_id}/decide")
def decide(campaign_id: str, entry_id: str, body: DecideIn,
           user: Principal = Depends(require("access_reviews", "edit"))):
    if body.decision not in DECISIONS:
        raise HTTPException(400, f"decision must be one of: {', '.join(DECISIONS)}")
    note = _clean(body.note)
    if body.decision in NOTE_REQUIRED and not note:
        raise HTTPException(400, f"a {body.decision.lower()} decision needs a note saying why")
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id)
            entry = _entry(conn, user.tenant_id, campaign_id, entry_id, lock=True)
            if camp["status"] != "IN_PROGRESS":
                raise HTTPException(409, "decisions can only be recorded while the review is in progress")
            if entry["revocation_actioned_at"]:
                raise HTTPException(409, "this revoke has already been actioned in the source "
                                         "system, so the decision can no longer change")
            pid = _actor_person(conn, user)
            now = now_iso()
            conn.execute(insert(t("access_review_decisions")).values(
                id=str(uuid.uuid4()), tenant_id=user.tenant_id, entry_id=entry_id,
                decision=body.decision, note=note, decided_by_person_id=pid, decided_at=now))
            e = t("access_review_entries")
            conn.execute(update(e).where(e.c.id == entry_id, e.c.tenant_id == user.tenant_id)
                         .values(decision=body.decision, decision_note=note,
                                 decided_by_person_id=pid, decided_at=now, updated_at=now))
            grant_status = reg.on_decision(                         # [1.6.0 #85]
                conn, user.tenant_id, entry_id=entry_id, campaign_id=campaign_id,
                decision=body.decision, note=note, actor_user_id=user.user_id)
    except HTTPException:
        raise
    except Exception as ex:
        logger.error(f"access review decide failed for {entry_id}: {ex}")
        raise HTTPException(500, "could not record the decision — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.decided", entity_type="access_review_entry",
                 entity_id=entry_id,
                 detail={"campaign_id": campaign_id, "decision": body.decision,
                         "previous": entry["decision"]})
    _log_grant_status(user, campaign_id, entry_id, grant_status)    # [1.6.0 #85]
    return {"id": entry_id, "decision": body.decision, "decided_at": now, "grant_status": grant_status}


def _log_grant_status(user: Principal, campaign_id: str, entry_id: str, status: str | None) -> None:
    """[1.6.0 #85] The register side of a decision, in the activity log (ids only)."""
    if status:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="access_register.grant_status_changed", entity_type="access_review_entry",
                     entity_id=entry_id, detail={"campaign_id": campaign_id, "status": status})


@router.post("/{campaign_id}/entries/{entry_id}/revoke-actioned")
def revoke_actioned(campaign_id: str, entry_id: str, body: ActionedIn,
                    user: Principal = Depends(require("access_reviews", "edit"))):
    note = _clean(body.note)
    if not note:
        raise HTTPException(400, "say how and where the access was removed")
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            entry = _entry(conn, user.tenant_id, campaign_id, entry_id, lock=True)
            if camp["status"] not in ("IN_PROGRESS", "PENDING_ACTIONS"):
                raise HTTPException(409, "revokes can only be marked actioned while the review "
                                         "is in progress or pending actions")
            if entry["decision"] != "REVOKE":
                raise HTTPException(409, "only a revoke decision can be marked actioned")
            if entry["revocation_actioned_at"]:
                raise HTTPException(409, "this revoke is already marked actioned")
            pid = _actor_person(conn, user)
            now = now_iso()
            e = t("access_review_entries")
            conn.execute(update(e).where(e.c.id == entry_id, e.c.tenant_id == user.tenant_id)
                         .values(revocation_actioned_at=now, revocation_actioned_by_person_id=pid,
                                 revocation_note=note, updated_at=now))
            grant_status = reg.on_revoke_actioned(                  # [1.6.0 #85]
                conn, user.tenant_id, entry_id=entry_id, campaign_id=campaign_id, note=note,
                actioned_at=now, actor_user_id=user.user_id)
            status = _close_if_actioned(conn, user, camp)
    except HTTPException:
        raise
    except Exception as ex:
        logger.error(f"access review revoke-actioned failed for {entry_id}: {ex}")
        raise HTTPException(500, "could not mark the revoke actioned — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.revoke_actioned", entity_type="access_review_entry",
                 entity_id=entry_id, detail={"campaign_id": campaign_id})
    _log_grant_status(user, campaign_id, entry_id, grant_status)    # [1.6.0 #85]
    if status == "COMPLETED" and camp["status"] != "COMPLETED":
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="access_review.completed", entity_type="access_review_campaign",
                     entity_id=campaign_id, detail={"status": "COMPLETED", "trigger": "last revoke actioned"})
    return {"id": entry_id, "revocation_actioned_at": now, "campaign_status": status,
            "grant_status": grant_status}


# --------------------------------------------------------------- evidence pack

def _pack(conn, user: Principal, camp: dict) -> tuple[str, str]:
    """(title, body_html) for the campaign as it stands now."""
    entries = _entries(conn, user.tenant_id, camp["id"])
    entries.sort(key=lambda r: ((r.get("source_name") or "").lower(),
                                (r.get("email") or r.get("account_name") or "").lower()))
    account = {r["id"]: r.get("email") or r.get("account_name") for r in entries}
    history = [{**h, "account": account.get(h["entry_id"])}
               for h in _history(conn, user.tenant_id, list(account))]
    who = None
    if user.user_id:
        u = t("users")
        who = conn.execute(select(func.coalesce(u.c.full_name, u.c.email))
                           .where(u.c.id == user.user_id)).scalar()
    owner = _person_names(conn, [camp["owner_person_id"]]).get(camp["owner_person_id"])
    body = ar.pack_html(campaign=camp, owner_name=owner, sources=_sources(conn, user.tenant_id, camp["id"]),
                        entries=entries, history=history, generated_at=now_iso(),
                        generated_by=who)
    return f"Access review: {camp['name']}", body


def _pack_label(conn, user: Principal, camp: dict) -> str:
    doc = _document_info(conn, user.tenant_id, camp["document_id"])
    return (doc or {}).get("version_label") or "1.0"


def _safe_name(name: str) -> str:
    keep = "".join(ch if ch.isalnum() or ch in " -_" else "-" for ch in name).strip()
    return (keep or "access-review")[:80]


@router.get("/{campaign_id}/pack.pdf")
def pack_pdf(campaign_id: str, user: Principal = Depends(require("access_reviews", "view")),
             conn=Depends(get_conn)):
    camp = _campaign(conn, user.tenant_id, campaign_id)
    title, body = _pack(conn, user, camp)
    brand = branding.letterhead(conn, user.tenant_id)
    pdf, _engine = render.render_pdf(
        title=title, body_md=body, classification=PACK_CLASSIFICATION,
        version_label=_pack_label(conn, user, camp), status=ar.STATUS_LABELS[camp["status"]],
        content_format="HTML", org=brand["org"], logo_data_uri=brand["logo_data_uri"],
        logo_w=brand["width"], logo_h=brand["height"])
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{_safe_name(title)}.pdf"'})


@router.get("/{campaign_id}/pack.docx")
def pack_docx(campaign_id: str, user: Principal = Depends(require("access_reviews", "view")),
              conn=Depends(get_conn)):
    camp = _campaign(conn, user.tenant_id, campaign_id)
    title, body = _pack(conn, user, camp)
    brand = branding.letterhead(conn, user.tenant_id)
    data = docx_export.render_docx(
        title=title, body_html=body, classification=PACK_CLASSIFICATION,
        version_label=_pack_label(conn, user, camp), status=ar.STATUS_LABELS[camp["status"]],
        content_format="HTML", org=brand["org"], logo=brand["logo"], logo_mime=brand["logo_mime"])
    return Response(data, media_type=DOCX_MIME, headers={
        "Content-Disposition": f'attachment; filename="{_safe_name(title)}.docx"'})


@router.post("/{campaign_id}/export-document")
def export_document(campaign_id: str, user: Principal = Depends(require("access_reviews", "edit"))):
    """Store the pack as a GENERATED document (evidence) and link it from the campaign.
    Each export publishes the next version and supersedes the previous one."""
    _also_require(user, "documents", "add")
    try:
        with engine.begin() as conn:
            camp = _campaign(conn, user.tenant_id, campaign_id, lock=True)
            if camp["status"] not in CLOSED:
                raise HTTPException(409, "complete the access review before storing its pack as a document")
            title, body = _pack(conn, user, camp)
            content = sanitize_document_html(body)
            now = now_iso()
            d, dv = t("documents"), t("document_versions")
            doc_id = camp["document_id"]
            major, minor, old_vid = 1, 0, None
            if doc_id:
                cur = conn.execute(select(d.c.current_published_version_id).where(
                    d.c.id == doc_id, d.c.tenant_id == user.tenant_id)).first()
                if cur is None:
                    doc_id = None
                else:
                    old_vid = cur[0]
                    last = conn.execute(select(dv.c.major, dv.c.minor).where(dv.c.document_id == doc_id)
                                        .order_by(dv.c.major.desc(), dv.c.minor.desc())).first()
                    if last:
                        major, minor = last[0], last[1] + 1
            if not doc_id:
                doc_id = str(uuid.uuid4())
                owner = camp["owner_person_id"] or _actor_person(conn, user)
                conn.execute(insert(d).values(
                    id=doc_id, tenant_id=user.tenant_id, title=title[:200],
                    description="Evidence pack generated from the access review campaign.",
                    document_type="REPORT", classification=PACK_CLASSIFICATION,
                    write_mode="GENERATED", generator_key="access_review",
                    owner_person_id=owner, review_cadence_months=None, status="ACTIVE",
                    created_at=now, updated_at=now))
            m = t("tenant_members")
            member_id = conn.execute(select(m.c.id).where(
                m.c.tenant_id == user.tenant_id, m.c.user_id == user.user_id)).scalar() \
                if user.user_id else None
            vid = str(uuid.uuid4())
            label = f"{major}.{minor}"
            conn.execute(insert(dv).values(
                id=vid, tenant_id=user.tenant_id, document_id=doc_id, major=major, minor=minor,
                content=content, content_format="HTML", status="PUBLISHED", published_at=now,
                changelog=f"Generated from the access review ({ar.STATUS_LABELS[camp['status']]}).",
                source_row_count=_counts(conn, user.tenant_id, [campaign_id])[campaign_id]["total"],
                created_by_member_id=member_id, created_at=now, updated_at=now))
            brand = branding.letterhead(conn, user.tenant_id)
            pdf, _engine = render.render_pdf(
                title=title, body_md=content, classification=PACK_CLASSIFICATION,
                version_label=label, status="PUBLISHED", content_format="HTML",
                org=brand["org"], logo_data_uri=brand["logo_data_uri"],
                logo_w=brand["width"], logo_h=brand["height"])
            key, sha, size = storage.save(user.tenant_id, pdf, f"{_safe_name(title)}-v{label}.pdf")
            file_id = str(uuid.uuid4())
            conn.execute(insert(t("files")).values(
                id=file_id, tenant_id=user.tenant_id, storage_key=key,
                original_name=f"{_safe_name(title)} v{label}.pdf", mime_type="application/pdf",
                size_bytes=size, sha256=sha, uploaded_by_member_id=member_id, created_at=now))
            conn.execute(update(dv).where(dv.c.id == vid).values(file_id=file_id))
            if old_vid:
                conn.execute(update(dv).where(dv.c.id == old_vid).values(status="SUPERSEDED"))
            conn.execute(update(d).where(d.c.id == doc_id, d.c.tenant_id == user.tenant_id)
                         .values(current_published_version_id=vid, updated_at=now))
            c = t("access_review_campaigns")
            conn.execute(update(c).where(c.c.id == campaign_id, c.c.tenant_id == user.tenant_id)
                         .values(document_id=doc_id, updated_at=now))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"access review export failed for {campaign_id}: {e}")
        raise HTTPException(500, "could not store the pack as a document — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="access_review.document_exported", entity_type="access_review_campaign",
                 entity_id=campaign_id, detail={"document_id": doc_id, "version": label})
    return {"document_id": doc_id, "version_id": vid, "version_label": label}
