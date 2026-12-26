"""#34 — privacy registers under Data inventory: RoPA, DPIA / TIA and data-subject rights requests.

  • Processing activities (the RoPA, GDPR Art. 30 / DPDP) link to data-inventory items and vendors.
  • A DPIA is DRAFT → IN_REVIEW → APPROVED | REJECTED. Sign-off is `privacy.approve`. A decided
    DPIA is frozen in the database (dpia_freeze_decided, dpia_answers_freeze); changing it means
    "amend", which creates version n+1 with the same reference. Approving the amendment marks the
    old version SUPERSEDED in the same transaction.
  • A rights request's due date is computed from the organisation's per-regime policy when it is
    logged (BOTH = the stricter law); overdue is derived, never stored. Every change writes the
    append-only timeline.
  • Requester PII (name, email, phone, identifiers, identity notes) never goes into activity_log
    details, webhook payloads or notification text: those carry the id and reference only.

Every query filters on the caller's tenant even though RLS would too (defence in depth). A link
target from another tenant is a 400 "… not found in this organisation", registers.py's rule; a
record id from another tenant is a 404.
"""

from __future__ import annotations

import csv
import datetime as dt
import functools
import inspect
import io
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import Field
from sqlalchemy import and_, delete, exists, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from api.core import activity, webhooks
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import IsoDate, StrictModel, now_iso
from api.domain import privacy as pv
from api.domain import privacy_catalog as catalog
from api.rendering.filenames import attachment

router = APIRouter(prefix="/privacy", tags=["privacy"])

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ROLE_LABEL = {"CONTROLLER": "Controller", "PROCESSOR": "Processor",
              "JOINT_CONTROLLER": "Joint controller"}
#: DPDP's wording for the same roles (a "Data Fiduciary" decides the purpose and means).
ROLE_LABEL_DPDP = {"CONTROLLER": "Data Fiduciary", "PROCESSOR": "Data Processor",
                   "JOINT_CONTROLLER": "Joint Data Fiduciary"}


def _safe(what: str):
    """The api/CLAUDE.md route pattern, once: intentional HTTP errors pass through unchanged;
    anything else is logged in full and answered with a generic 500 that leaks nothing."""
    def wrap(fn):
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def run_async(*a, **kw):
                try:
                    return await fn(*a, **kw)
                except HTTPException:
                    raise
                except Exception as e:
                    logger.error(f"{what} failed: {e!r}")
                    raise HTTPException(500, "something went wrong — try again")
            return run_async

        @functools.wraps(fn)
        def run(*a, **kw):
            try:
                return fn(*a, **kw)
            except HTTPException:
                raise
            except Exception as e:
                logger.error(f"{what} failed: {e!r}")
                raise HTTPException(500, "something went wrong — try again")
        return run
    return wrap


# ------------------------------------------------------------------ shared helpers

def _norm(vals: dict) -> dict:
    """Blank strings → None, so a cleared form field clears the column instead of storing ""."""
    out = {}
    for k, v in vals.items():
        if isinstance(v, str):
            v = v.strip() or None
        out[k] = v
    return out


def _clean_list(vals: list[str] | None, *, upper: bool = False) -> list[str]:
    out = []
    for v in vals or []:
        v = (v or "").strip()
        if v:
            out.append(v.upper() if upper else v)
    return list(dict.fromkeys(out))


def _one_of(name: str, value, allowed) -> None:
    if value is not None and value not in allowed:
        raise HTTPException(400, f"{name.replace('_', ' ')} must be one of {', '.join(allowed)}")


def _not_blank(vals: dict, *keys: str) -> None:
    for k in keys:
        if k in vals and vals[k] is None:
            raise HTTPException(400, f"{k.replace('_', ' ')} cannot be empty")


def _must_exist(conn, table: str, tenant_id: str, rid: str | None, what: str) -> None:
    if rid is None:
        return
    tb = t(table)
    if conn.execute(select(tb.c.id).where(tb.c.id == rid, tb.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, f"{what} not found in this organisation")


def _person_name(conn, tenant_id: str, person_id: str | None) -> str | None:
    if not person_id:
        return None
    ppl = t("people")
    return conn.execute(select(ppl.c.full_name).where(
        ppl.c.id == person_id, ppl.c.tenant_id == tenant_id)).scalar()


def _caller_person(conn, user: Principal) -> str | None:
    ppl = t("people")
    if not user.user_id:
        return None
    return conn.execute(select(ppl.c.id).where(
        ppl.c.tenant_id == user.tenant_id, ppl.c.user_id == user.user_id)).scalar()


def _log(user: Principal, action: str, entity_type: str, entity_id: str | None, detail: dict) -> None:
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action=action,
                 entity_type=entity_type, entity_id=entity_id, detail=detail)


def _csv_cell(v) -> str:
    v = "" if v is None else str(v)
    # A cell starting with one of these is run as a formula by Excel (CSV injection).
    return "'" + v if v and v[0] in "=+-@\t\r" else v


def _csv_response(columns: list[str], rows: list[dict], filename: str) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(columns)
    for r in rows:
        w.writerow([_csv_cell(r.get(c)) for c in columns])
    # utf-8-sig: a BOM so Excel reads non-ASCII names correctly. Still UTF-8.
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(filename)})


def _md(v) -> str:
    v = "" if v is None else str(v)
    return v.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ") or "—"


def _pdf(conn, tenant_id: str, title: str, body: list[str], status: str, version_label: str) -> bytes:
    from api.rendering import branding, render
    lh = branding.letterhead(conn, tenant_id)
    pdf, _engine = render.render_pdf(
        title=title, body_md="\n".join(body), classification="CONFIDENTIAL",
        version_label=version_label, status=status, org=lh["org"],
        logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"], logo_h=lh["height"])
    return pdf


def _pdf_response(pdf: bytes, filename: str) -> Response:
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(filename)})


# ------------------------------------------------------------------ summary

@router.get("/summary")
@_safe("privacy summary")
def summary(user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    tid = user.tenant_id
    pa, d, rr = t("processing_activities"), t("dpias"), t("rights_requests")
    activities = {s: 0 for s in pv.PA_STATUSES}
    activities.update(dict(conn.execute(select(pa.c.status, func.count()).where(
        pa.c.tenant_id == tid).group_by(pa.c.status)).all()))
    dpias = {s: 0 for s in pv.DPIA_STATUSES}
    dpias.update(dict(conn.execute(select(d.c.status, func.count()).where(
        d.c.tenant_id == tid).group_by(d.c.status)).all()))
    today = pv.utc_today()
    requests = {r: {"open": 0, "overdue": 0, "due_7d": 0} for r in pv.REGIMES}
    for row in conn.execute(select(rr.c.regime, rr.c.status, rr.c.due_at, rr.c.extended_due_at,
                                   rr.c.completed_at).where(
            rr.c.tenant_id == tid, rr.c.status.in_(pv.OPEN_STATUSES))).mappings():
        der = pv.derive(dict(row), today)
        bucket = requests[row["regime"]]
        bucket["open"] += 1
        if der["overdue"]:
            bucket["overdue"] += 1
        elif der["days_left"] <= 7:
            bucket["due_7d"] += 1
    totals = {k: sum(b[k] for b in requests.values()) for k in ("open", "overdue", "due_7d")}
    return {"activities": activities, "dpias": dpias, "requests": requests,
            "requests_total": totals}


# ================================================================== RoPA

class ThirdPartyLink(StrictModel):
    third_party_id: str
    role: str = "PROCESSOR"


class ActivityIn(StrictModel):
    name: str
    purpose: str
    regime: str
    description: str | None = None
    our_role: str = "CONTROLLER"
    legal_basis: str | None = None
    data_subject_categories: list[str] = Field(default_factory=list)
    personal_data_categories: list[str] = Field(default_factory=list)
    special_category_data: bool = False
    children_data: bool = False
    sources: str | None = None
    recipients_note: str | None = None
    cross_border_transfer: bool = False
    transfer_countries: list[str] = Field(default_factory=list)
    transfer_mechanism: str | None = None
    retention_period: str | None = None
    security_measures: str | None = None
    owner_person_id: str | None = None
    status: str = "DRAFT"
    dpia_required: str = "UNKNOWN"
    last_reviewed_at: IsoDate = None
    next_review_at: IsoDate = None
    data_item_ids: list[str] = Field(default_factory=list)
    third_parties: list[ThirdPartyLink] = Field(default_factory=list)


class ActivityPatch(StrictModel):
    name: str | None = None
    purpose: str | None = None
    regime: str | None = None
    description: str | None = None
    our_role: str | None = None
    legal_basis: str | None = None
    data_subject_categories: list[str] | None = None
    personal_data_categories: list[str] | None = None
    special_category_data: bool | None = None
    children_data: bool | None = None
    sources: str | None = None
    recipients_note: str | None = None
    cross_border_transfer: bool | None = None
    transfer_countries: list[str] | None = None
    transfer_mechanism: str | None = None
    retention_period: str | None = None
    security_measures: str | None = None
    owner_person_id: str | None = None
    status: str | None = None
    dpia_required: str | None = None
    last_reviewed_at: IsoDate = None
    next_review_at: IsoDate = None


class DataItemsIn(StrictModel):
    data_item_ids: list[str]


class ThirdPartiesIn(StrictModel):
    links: list[ThirdPartyLink]


_PA_LISTS = ("data_subject_categories", "personal_data_categories", "transfer_countries")
_PA_REQUIRED = ("name", "purpose", "regime", "our_role", "status", "dpia_required",
                "special_category_data", "children_data", "cross_border_transfer")


def _pa_vals(raw: dict) -> dict:
    vals = _norm(raw)
    for k in _PA_LISTS:
        if k in vals:
            vals[k] = _clean_list(vals[k], upper=(k == "transfer_countries"))
    return vals


def _pa_validate(vals: dict, merged: dict) -> None:
    _not_blank(vals, *_PA_REQUIRED)
    _one_of("regime", vals.get("regime"), pv.REGIMES)
    _one_of("our_role", vals.get("our_role"), pv.OUR_ROLES)
    _one_of("status", vals.get("status"), pv.PA_STATUSES)
    _one_of("dpia_required", vals.get("dpia_required"), ("UNKNOWN", "YES", "NO"))
    if merged.get("cross_border_transfer") and not merged.get("transfer_countries"):
        raise HTTPException(400, "a cross-border transfer needs at least one destination country")


def _get_pa(conn, tenant_id: str, pa_id: str, *, lock: bool = False) -> dict:
    pa = t("processing_activities")
    q = select(pa).where(pa.c.id == pa_id, pa.c.tenant_id == tenant_id)
    if lock:
        q = q.with_for_update()
    row = conn.execute(q).mappings().first()
    if row is None:
        raise HTTPException(404, "processing activity not found")
    return dict(row)


def _set_data_items(conn, tenant_id: str, pa_id: str, ids: list[str]) -> None:
    padi = t("processing_activity_data_items")
    ids = list(dict.fromkeys(ids))
    for did in ids:
        _must_exist(conn, "data_items", tenant_id, did, "data item")
    conn.execute(delete(padi).where(padi.c.tenant_id == tenant_id,
                                    padi.c.processing_activity_id == pa_id))
    for did in ids:
        conn.execute(insert(padi).values(tenant_id=tenant_id, processing_activity_id=pa_id,
                                         data_item_id=did, created_at=now_iso()))


def _set_third_parties(conn, tenant_id: str, pa_id: str, links: list[ThirdPartyLink]) -> None:
    patp = t("processing_activity_third_parties")
    seen: dict[str, str] = {}
    for link in links:
        _one_of("role", link.role, pv.TP_ROLES)
        _must_exist(conn, "third_parties", tenant_id, link.third_party_id, "third party")
        seen[link.third_party_id] = link.role
    conn.execute(delete(patp).where(patp.c.tenant_id == tenant_id,
                                    patp.c.processing_activity_id == pa_id))
    for tp_id, role in seen.items():
        conn.execute(insert(patp).values(tenant_id=tenant_id, processing_activity_id=pa_id,
                                         third_party_id=tp_id, role=role, created_at=now_iso()))


def _pa_list_stmt(tenant_id: str):
    pa, ppl = t("processing_activities"), t("people")
    padi, patp, d, rr = (t("processing_activity_data_items"), t("processing_activity_third_parties"),
                         t("dpias"), t("rights_requests"))

    def count(tb, col, *extra):
        return (select(func.count()).select_from(tb)
                .where(col == pa.c.id, tb.c.tenant_id == tenant_id, *extra).scalar_subquery())

    return (select(pa, ppl.c.full_name.label("owner_name"),
                   count(padi, padi.c.processing_activity_id).label("data_item_count"),
                   count(patp, patp.c.processing_activity_id).label("third_party_count"),
                   count(d, d.c.processing_activity_id).label("dpia_count"),
                   count(rr, rr.c.processing_activity_id,
                         rr.c.status.in_(pv.OPEN_STATUSES)).label("open_request_count"))
            .select_from(pa.outerjoin(ppl, and_(ppl.c.id == pa.c.owner_person_id,
                                                ppl.c.tenant_id == pa.c.tenant_id)))
            .where(pa.c.tenant_id == tenant_id))


def _pa_rows(conn, tenant_id: str, *, q=None, status=None, regime=None, data_item_id=None,
             third_party_id=None) -> list[dict]:
    pa = t("processing_activities")
    padi, patp = t("processing_activity_data_items"), t("processing_activity_third_parties")
    _one_of("status", status, pv.PA_STATUSES)
    _one_of("regime", regime, pv.REGIMES)
    stmt = _pa_list_stmt(tenant_id)
    if status:
        stmt = stmt.where(pa.c.status == status)
    if regime:
        stmt = stmt.where(pa.c.regime == regime)
    if data_item_id:
        stmt = stmt.where(exists().where(padi.c.processing_activity_id == pa.c.id,
                                         padi.c.data_item_id == data_item_id,
                                         padi.c.tenant_id == tenant_id))
    if third_party_id:
        stmt = stmt.where(exists().where(patp.c.processing_activity_id == pa.c.id,
                                         patp.c.third_party_id == third_party_id,
                                         patp.c.tenant_id == tenant_id))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(*(func.lower(func.coalesce(c, "")).like(like) for c in (
            pa.c.name, pa.c.reference, pa.c.purpose, pa.c.legal_basis))))
    return [dict(r) for r in conn.execute(stmt.order_by(pa.c.reference)).mappings()]


@router.get("/processing-activities")
@_safe("list processing activities")
def list_activities(q: str | None = Query(None), status: str | None = Query(None),
                    regime: str | None = Query(None), data_item_id: str | None = Query(None),
                    third_party_id: str | None = Query(None),
                    user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    return _pa_rows(conn, user.tenant_id, q=(q or "").strip() or None, status=status,
                    regime=regime, data_item_id=data_item_id, third_party_id=third_party_id)


@router.get("/data-item-usage")
@_safe("data item usage")
def data_item_usage(user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    padi = t("processing_activity_data_items")
    return dict(conn.execute(select(padi.c.data_item_id, func.count()).where(
        padi.c.tenant_id == user.tenant_id).group_by(padi.c.data_item_id)).all())


@router.post("/processing-activities", status_code=201)
@_safe("create processing activity")
def create_activity(body: ActivityIn, user: Principal = Depends(require("privacy", "add"))):
    raw = body.model_dump()
    item_ids, tp_links = raw.pop("data_item_ids"), body.third_parties
    raw.pop("third_parties")
    vals = _pa_vals(raw)
    _pa_validate(vals, vals)
    pid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        _must_exist(conn, "people", user.tenant_id, vals.get("owner_person_id"), "owner")
        ref = pv.insert_with_reference(conn, "processing_activities", user.tenant_id, "PA", dict(
            id=pid, tenant_id=user.tenant_id, created_by_user_id=user.user_id, created_at=now,
            updated_at=now, **vals))
        _set_data_items(conn, user.tenant_id, pid, item_ids)
        _set_third_parties(conn, user.tenant_id, pid, tp_links)
    _log(user, "privacy.activity_created", "processing_activity", pid,
         {"reference": ref, "regime": vals["regime"]})
    return {"id": pid, "reference": ref}


def _activity_report_rows(conn, tenant_id: str, regime: str | None) -> list[dict]:
    rows = _pa_rows(conn, tenant_id, regime=regime)
    ids = [r["id"] for r in rows]
    items: dict[str, list[str]] = {}
    vendors: dict[str, list[str]] = {}
    if ids:
        padi, di = t("processing_activity_data_items"), t("data_items")
        for r in conn.execute(select(padi.c.processing_activity_id, di.c.name)
                              .join(di, and_(di.c.id == padi.c.data_item_id,
                                             di.c.tenant_id == padi.c.tenant_id))
                              .where(padi.c.tenant_id == tenant_id,
                                     padi.c.processing_activity_id.in_(ids))
                              .order_by(di.c.name)).mappings():
            items.setdefault(r["processing_activity_id"], []).append(r["name"])
        patp, tp = t("processing_activity_third_parties"), t("third_parties")
        for r in conn.execute(select(patp.c.processing_activity_id, patp.c.role, tp.c.name)
                              .join(tp, and_(tp.c.id == patp.c.third_party_id,
                                             tp.c.tenant_id == patp.c.tenant_id))
                              .where(patp.c.tenant_id == tenant_id,
                                     patp.c.processing_activity_id.in_(ids))
                              .order_by(tp.c.name)).mappings():
            vendors.setdefault(r["processing_activity_id"], []).append(
                f"{r['name']} ({r['role'].replace('_', ' ').lower()})")
    out = []
    for r in rows:
        labels = ROLE_LABEL_DPDP if r["regime"] == "DPDP" else ROLE_LABEL
        out.append({
            "reference": r["reference"], "name": r["name"], "purpose": r["purpose"],
            "regime": r["regime"], "our_role": labels[r["our_role"]],
            "legal_basis": r["legal_basis"],
            "data_subject_categories": "; ".join(r["data_subject_categories"] or []),
            "personal_data_categories": "; ".join(r["personal_data_categories"] or []),
            "special_category_data": "yes" if r["special_category_data"] else "no",
            "children_data": "yes" if r["children_data"] else "no",
            "sources": r["sources"], "recipients": r["recipients_note"],
            "vendors": "; ".join(vendors.get(r["id"], [])),
            "data_items": "; ".join(items.get(r["id"], [])),
            "cross_border_transfer": "yes" if r["cross_border_transfer"] else "no",
            "transfer_countries": "; ".join(r["transfer_countries"] or []),
            "transfer_mechanism": r["transfer_mechanism"],
            "retention_period": r["retention_period"],
            "security_measures": r["security_measures"], "owner": r["owner_name"],
            "status": r["status"], "dpia_required": r["dpia_required"],
            "last_reviewed": (r["last_reviewed_at"] or "")[:10],
            "next_review": (r["next_review_at"] or "")[:10],
        })
    return out


ROPA_COLUMNS = ["reference", "name", "purpose", "regime", "our_role", "legal_basis",
                "data_subject_categories", "personal_data_categories", "special_category_data",
                "children_data", "sources", "recipients", "vendors", "data_items",
                "cross_border_transfer", "transfer_countries", "transfer_mechanism",
                "retention_period", "security_measures", "owner", "status", "dpia_required",
                "last_reviewed", "next_review"]


@router.get("/processing-activities/report.csv")
@_safe("RoPA csv")
def ropa_csv(regime: str | None = Query(None),
             user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    rows = _activity_report_rows(conn, user.tenant_id, regime)
    _log(user, "privacy.report_exported", "processing_activity", None,
         {"report": "ropa", "format": "csv", "regime": regime, "rows": len(rows)})
    return _csv_response(ROPA_COLUMNS, rows,
                         f"record-of-processing-{pv.utc_today().isoformat()}.csv")


@router.get("/processing-activities/report.pdf")
@_safe("RoPA pdf")
def ropa_pdf(regime: str | None = Query(None),
             user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    rows = _activity_report_rows(conn, user.tenant_id, regime)
    today = pv.utc_today().isoformat()
    scope = f"regime {regime}" if regime else "every regime"
    body = [f"Generated {today}. Scope: {scope}. {len(rows)} processing activit"
            f"{'y' if len(rows) == 1 else 'ies'}.", ""]
    if not rows:
        body.append("No processing activities recorded.")
    for r in rows:
        body += [f"## {_md(r['reference'])} · {_md(r['name'])}", "",
                 "| Field | Record |", "|---|---|"]
        for label, key in (("Purpose", "purpose"), ("Regime", "regime"), ("Our role", "our_role"),
                           ("Legal basis / ground", "legal_basis"),
                           ("Data subjects", "data_subject_categories"),
                           ("Personal data", "personal_data_categories"),
                           ("Special-category / sensitive data", "special_category_data"),
                           ("Children's data", "children_data"), ("Sources", "sources"),
                           ("Recipients", "recipients"), ("Vendors", "vendors"),
                           ("Data inventory items", "data_items"),
                           ("Cross-border transfer", "cross_border_transfer"),
                           ("Destination countries", "transfer_countries"),
                           ("Transfer mechanism", "transfer_mechanism"),
                           ("Retention", "retention_period"),
                           ("Security measures", "security_measures"), ("Owner", "owner"),
                           ("Status", "status"), ("DPIA required", "dpia_required"),
                           ("Last reviewed", "last_reviewed"), ("Next review", "next_review")):
            body.append(f"| {label} | {_md(r[key])} |")
        body.append("")
    pdf = _pdf(conn, user.tenant_id, "Record of processing activities: GDPR Art. 30 / DPDP",
               body, "REPORT", today)
    _log(user, "privacy.report_exported", "processing_activity", None,
         {"report": "ropa", "format": "pdf", "regime": regime, "rows": len(rows)})
    return _pdf_response(pdf, f"record-of-processing-{today}.pdf")


@router.get("/processing-activities/{pa_id}")
@_safe("processing activity detail")
def activity_detail(pa_id: str, user: Principal = Depends(require("privacy", "view")),
                    conn=Depends(get_conn)):
    tid = user.tenant_id
    pa = t("processing_activities")
    row = conn.execute(_pa_list_stmt(tid).where(pa.c.id == pa_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "processing activity not found")
    out = dict(row)
    padi, di = t("processing_activity_data_items"), t("data_items")
    out["data_items"] = [dict(r) for r in conn.execute(
        select(di.c.id, di.c.name, di.c.classification)
        .join(padi, and_(padi.c.data_item_id == di.c.id, padi.c.tenant_id == di.c.tenant_id))
        .where(padi.c.processing_activity_id == pa_id, padi.c.tenant_id == tid)
        .order_by(di.c.name)).mappings()]
    patp, tp = t("processing_activity_third_parties"), t("third_parties")
    out["third_parties"] = [dict(r) for r in conn.execute(
        select(tp.c.id, tp.c.name, patp.c.role)
        .join(patp, and_(patp.c.third_party_id == tp.c.id, patp.c.tenant_id == tp.c.tenant_id))
        .where(patp.c.processing_activity_id == pa_id, patp.c.tenant_id == tid)
        .order_by(tp.c.name)).mappings()]
    d = t("dpias")
    out["dpias"] = [dict(r) for r in conn.execute(
        select(d.c.id, d.c.reference, d.c.version, d.c.kind, d.c.title, d.c.status)
        .where(d.c.processing_activity_id == pa_id, d.c.tenant_id == tid)
        .order_by(d.c.reference, d.c.version.desc())).mappings()]
    rr = t("rights_requests")
    today = pv.utc_today()
    out["rights_requests"] = [
        {"id": r["id"], "reference": r["reference"], "request_type": r["request_type"],
         "status": r["status"], **pv.derive(dict(r), today)}
        for r in conn.execute(select(rr.c.id, rr.c.reference, rr.c.request_type, rr.c.status,
                                     rr.c.due_at, rr.c.extended_due_at, rr.c.completed_at)
                              .where(rr.c.processing_activity_id == pa_id, rr.c.tenant_id == tid,
                                     rr.c.status.in_(pv.OPEN_STATUSES))
                              .order_by(rr.c.due_at)).mappings()]
    return out


@router.patch("/processing-activities/{pa_id}")
@_safe("update processing activity")
def update_activity(pa_id: str, body: ActivityPatch,
                    user: Principal = Depends(require("privacy", "edit"))):
    vals = _pa_vals(body.model_dump(exclude_unset=True))
    if not vals:
        return {"ok": True}
    with engine.begin() as conn:
        cur = _get_pa(conn, user.tenant_id, pa_id, lock=True)
        _pa_validate(vals, {**cur, **vals})
        if "owner_person_id" in vals:
            _must_exist(conn, "people", user.tenant_id, vals["owner_person_id"], "owner")
        pa = t("processing_activities")
        conn.execute(update(pa).where(pa.c.id == pa_id, pa.c.tenant_id == user.tenant_id)
                     .values(**vals))
    _log(user, "privacy.activity_updated", "processing_activity", pa_id,
         {"reference": cur["reference"], "fields": sorted(vals)})
    return {"ok": True}


@router.delete("/processing-activities/{pa_id}")
@_safe("delete processing activity")
def delete_activity(pa_id: str, user: Principal = Depends(require("privacy", "delete"))):
    with engine.begin() as conn:
        cur = _get_pa(conn, user.tenant_id, pa_id, lock=True)
        pa = t("processing_activities")
        # DPIAs and rights requests keep their record: both FKs are SET NULL (processing_activity_id).
        conn.execute(delete(pa).where(pa.c.id == pa_id, pa.c.tenant_id == user.tenant_id))
    _log(user, "privacy.activity_deleted", "processing_activity", pa_id,
         {"reference": cur["reference"]})
    return {"ok": True}


@router.put("/processing-activities/{pa_id}/data-items")
@_safe("link data items")
def put_data_items(pa_id: str, body: DataItemsIn,
                   user: Principal = Depends(require("privacy", "edit"))):
    with engine.begin() as conn:
        cur = _get_pa(conn, user.tenant_id, pa_id, lock=True)
        _set_data_items(conn, user.tenant_id, pa_id, body.data_item_ids)
    _log(user, "privacy.activity_data_items_set", "processing_activity", pa_id,
         {"reference": cur["reference"], "count": len(set(body.data_item_ids))})
    return {"ok": True}


@router.put("/processing-activities/{pa_id}/third-parties")
@_safe("link third parties")
def put_third_parties(pa_id: str, body: ThirdPartiesIn,
                      user: Principal = Depends(require("privacy", "edit"))):
    with engine.begin() as conn:
        cur = _get_pa(conn, user.tenant_id, pa_id, lock=True)
        _set_third_parties(conn, user.tenant_id, pa_id, body.links)
    _log(user, "privacy.activity_third_parties_set", "processing_activity", pa_id,
         {"reference": cur["reference"], "count": len({x.third_party_id for x in body.links})})
    return {"ok": True}


# ================================================================== DPIA

class DpiaIn(StrictModel):
    title: str
    kind: str = "DPIA"
    regime: str | None = None
    processing_activity_id: str | None = None
    project_description: str | None = None
    owner_person_id: str | None = None
    reviewer_person_id: str | None = None


class DpiaPatch(StrictModel):
    title: str | None = None
    regime: str | None = None
    processing_activity_id: str | None = None
    project_description: str | None = None
    screening_result: str | None = None
    risk_description: str | None = None
    inherent_risk: str | None = None
    measures: str | None = None
    residual_risk: str | None = None
    dpo_consulted: bool | None = None
    dpo_advice: str | None = None
    prior_consultation_required: bool | None = None
    owner_person_id: str | None = None
    reviewer_person_id: str | None = None
    next_review_at: IsoDate = None


class AnswerIn(StrictModel):
    question_key: str
    answer_choice: str | None = None
    answer_text: str | None = None


class AnswersIn(StrictModel):
    answers: list[AnswerIn]


class DecideIn(StrictModel):
    decision: str
    note: str | None = None
    signed_off_by_person_id: str | None = None
    next_review_at: IsoDate = None


class AmendIn(StrictModel):
    reason: str


class EvidenceLinkIn(StrictModel):
    evidence_id: str


class RiskLinkIn(StrictModel):
    risk_id: str


class DpiaFindingIn(StrictModel):
    title: str
    description: str | None = None
    due_at: IsoDate = None
    owner_person_id: str | None = None


def _get_dpia(conn, tenant_id: str, dpia_id: str, *, lock: bool = False) -> dict:
    d = t("dpias")
    q = select(d).where(d.c.id == dpia_id, d.c.tenant_id == tenant_id)
    if lock:
        q = q.with_for_update()
    row = conn.execute(q).mappings().first()
    if row is None:
        raise HTTPException(404, "DPIA not found")
    return dict(row)


def _answers(conn, tenant_id: str, dpia_id: str) -> list[dict]:
    a = t("dpia_answers")
    order = {q.key: i for i, q in enumerate(catalog.SCREENING + catalog.NECESSITY + catalog.RISKS
                                            + catalog.MEASURES + catalog.TRANSFER)}
    rows = [dict(r) for r in conn.execute(select(a).where(
        a.c.dpia_id == dpia_id, a.c.tenant_id == tenant_id)).mappings()]
    for r in rows:
        q = catalog.get(r["question_key"])
        r["group"] = q.group if q else ""
    return sorted(rows, key=lambda r: order.get(r["question_key"], 10_000))


def _require_draft(row: dict, what: str = "edited") -> None:
    if row["status"] != "DRAFT":
        raise HTTPException(409, f"only a draft DPIA can be {what} (this one is "
                                 f"{row['status'].replace('_', ' ').lower()}); amend it instead"
                            if row["status"] in ("APPROVED", "REJECTED") else
                            f"only a draft DPIA can be {what} (this one is "
                            f"{row['status'].replace('_', ' ').lower()})")


def _is_head(conn, tenant_id: str, dpia_id: str) -> bool:
    d = t("dpias")
    return conn.execute(select(d.c.id).where(d.c.tenant_id == tenant_id,
                                             d.c.supersedes_id == dpia_id)).first() is None


def _dpia_list_stmt(tenant_id: str):
    d, ppl, pa = t("dpias"), t("people"), t("processing_activities")
    rev = ppl.alias("rev")
    succ = d.alias("succ")
    is_head = ~exists().where(succ.c.supersedes_id == d.c.id, succ.c.tenant_id == tenant_id)
    return (select(d, ppl.c.full_name.label("owner_name"), rev.c.full_name.label("reviewer_name"),
                   pa.c.reference.label("activity_reference"), pa.c.name.label("activity_name"),
                   is_head.label("is_head"))
            .select_from(d.outerjoin(ppl, and_(ppl.c.id == d.c.owner_person_id,
                                               ppl.c.tenant_id == d.c.tenant_id))
                         .outerjoin(rev, and_(rev.c.id == d.c.reviewer_person_id,
                                              rev.c.tenant_id == d.c.tenant_id))
                         .outerjoin(pa, and_(pa.c.id == d.c.processing_activity_id,
                                             pa.c.tenant_id == d.c.tenant_id)))
            .where(d.c.tenant_id == tenant_id))


@router.get("/dpias")
@_safe("list DPIAs")
def list_dpias(status: str | None = Query(None), regime: str | None = Query(None),
               kind: str | None = Query(None), processing_activity_id: str | None = Query(None),
               all_versions: bool = Query(False), q: str | None = Query(None),
               user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    _one_of("status", status, pv.DPIA_STATUSES)
    _one_of("regime", regime, pv.REGIMES)
    _one_of("kind", kind, pv.DPIA_KINDS)
    d = t("dpias")
    stmt = _dpia_list_stmt(user.tenant_id)
    if status:
        stmt = stmt.where(d.c.status == status)
    if regime:
        stmt = stmt.where(d.c.regime == regime)
    if kind:
        stmt = stmt.where(d.c.kind == kind)
    if processing_activity_id:
        stmt = stmt.where(d.c.processing_activity_id == processing_activity_id)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(d.c.title).like(like), func.lower(d.c.reference).like(like)))
    rows = [dict(r) for r in conn.execute(stmt.order_by(d.c.reference, d.c.version.desc())).mappings()]
    if not all_versions:
        rows = [r for r in rows if r["is_head"]]
    return rows


@router.post("/dpias", status_code=201)
@_safe("create DPIA")
def create_dpia(body: DpiaIn, user: Principal = Depends(require("privacy", "add"))):
    vals = _norm(body.model_dump())
    _not_blank(vals, "title", "kind")
    _one_of("kind", vals["kind"], pv.DPIA_KINDS)
    _one_of("regime", vals.get("regime"), pv.REGIMES)
    did, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        if vals.get("processing_activity_id"):
            pa = _get_pa_for_link(conn, user.tenant_id, vals["processing_activity_id"])
            vals["regime"] = vals.get("regime") or pa["regime"]
            # Kept on the DPIA so it still says what it assessed if the activity is deleted
            # (dpia_pa_fk is SET NULL and dpia_subject needs one of the two).
            vals["project_description"] = vals.get("project_description") or (
                f"{pa['reference']} {pa['name']}: {pa['purpose']}")
            vals["owner_person_id"] = vals.get("owner_person_id") or pa["owner_person_id"]
        if not vals.get("project_description"):
            raise HTTPException(400, "link a processing activity or describe the project")
        if not vals.get("regime"):
            raise HTTPException(400, "regime is required (GDPR, DPDP or BOTH)")
        _must_exist(conn, "people", user.tenant_id, vals.get("owner_person_id"), "owner")
        _must_exist(conn, "people", user.tenant_id, vals.get("reviewer_person_id"), "reviewer")
        ref = pv.insert_with_reference(conn, "dpias", user.tenant_id, vals["kind"], dict(
            id=did, tenant_id=user.tenant_id, version=1, status="DRAFT",
            created_by_user_id=user.user_id, created_at=now, updated_at=now, **vals))
        a = t("dpia_answers")
        conn.execute(insert(a), [
            {"tenant_id": user.tenant_id, "dpia_id": did, "question_key": q.key,
             "section": q.section, "question_text": q.text, "updated_at": now}
            for q in catalog.questions(vals["kind"])])
    _log(user, "privacy.dpia_created", "dpia", did,
         {"reference": ref, "version": 1, "kind": vals["kind"], "regime": vals["regime"]})
    return {"id": did, "reference": ref, "version": 1}


def _get_pa_for_link(conn, tenant_id: str, pa_id: str) -> dict:
    pa = t("processing_activities")
    row = conn.execute(select(pa).where(pa.c.id == pa_id, pa.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(400, "processing activity not found in this organisation")
    return dict(row)


@router.get("/dpias/{dpia_id}")
@_safe("DPIA detail")
def dpia_detail(dpia_id: str, user: Principal = Depends(require("privacy", "view")),
                conn=Depends(get_conn)):
    return _dpia_full(conn, user.tenant_id, dpia_id)


def _dpia_full(conn, tid: str, dpia_id: str) -> dict:
    d = t("dpias")
    row = conn.execute(_dpia_list_stmt(tid).where(d.c.id == dpia_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "DPIA not found")
    out = dict(row)
    out["answers"] = _answers(conn, tid, dpia_id)
    out["screening_suggestion"] = catalog.suggest_screening(
        {a["question_key"]: a["answer_choice"] for a in out["answers"]})
    out["section_labels"] = catalog.SECTION_LABELS
    out["signed_off_by_name"] = _person_name(conn, tid, out["signed_off_by_person_id"])
    users = t("users")
    out["decided_by_name"] = conn.execute(select(users.c.full_name).where(
        users.c.id == out["decided_by_user_id"])).scalar() if out["decided_by_user_id"] else None
    de, ev = t("dpia_evidence"), t("evidence")
    out["evidence"] = [dict(r) for r in conn.execute(
        select(ev.c.id, ev.c.title, ev.c.evidence_type, ev.c.valid_until)
        .join(de, and_(de.c.evidence_id == ev.c.id, de.c.tenant_id == ev.c.tenant_id))
        .where(de.c.dpia_id == dpia_id, de.c.tenant_id == tid).order_by(ev.c.title)).mappings()]
    dr, rk = t("dpia_risks"), t("risks")
    out["risks"] = [dict(r) for r in conn.execute(
        select(rk.c.id, rk.c.reference, rk.c.title, rk.c.status)
        .join(dr, and_(dr.c.risk_id == rk.c.id, dr.c.tenant_id == rk.c.tenant_id))
        .where(dr.c.dpia_id == dpia_id, dr.c.tenant_id == tid).order_by(rk.c.title)).mappings()]
    df, f = t("dpia_findings"), t("findings")
    out["findings"] = [dict(r) for r in conn.execute(
        select(f.c.id, f.c.reference, f.c.title, f.c.status, f.c.due_at)
        .join(df, and_(df.c.finding_id == f.c.id, df.c.tenant_id == f.c.tenant_id))
        .where(df.c.dpia_id == dpia_id, df.c.tenant_id == tid).order_by(f.c.reference)).mappings()]
    out["versions"] = [dict(r) for r in conn.execute(
        select(d.c.id, d.c.version, d.c.status, d.c.decided_at, d.c.amendment_reason)
        .where(d.c.tenant_id == tid, d.c.reference == out["reference"])
        .order_by(d.c.version.desc())).mappings()]
    out["frozen"] = out["status"] in pv.DECIDED
    return out


_DPIA_REQUIRED = ("title", "regime", "screening_result", "dpo_consulted",
                  "prior_consultation_required")


@router.patch("/dpias/{dpia_id}")
@_safe("update DPIA")
def update_dpia(dpia_id: str, body: DpiaPatch, user: Principal = Depends(require("privacy", "edit"))):
    vals = _norm(body.model_dump(exclude_unset=True))
    if not vals:
        return {"ok": True}
    _not_blank(vals, *_DPIA_REQUIRED)
    _one_of("regime", vals.get("regime"), pv.REGIMES)
    _one_of("screening_result", vals.get("screening_result"),
            ("REQUIRED", "NOT_REQUIRED", "UNDETERMINED"))
    _one_of("inherent_risk", vals.get("inherent_risk"), pv.RISK_LEVELS)
    _one_of("residual_risk", vals.get("residual_risk"), pv.RISK_LEVELS)
    d = t("dpias")
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        # An approved DPIA's review date is bookkeeping, not content: the freeze trigger allows it.
        if not (cur["status"] == "APPROVED" and set(vals) == {"next_review_at"}):
            _require_draft(cur)
        merged = {**cur, **vals}
        if not merged.get("processing_activity_id") and not merged.get("project_description"):
            raise HTTPException(400, "link a processing activity or describe the project")
        if vals.get("processing_activity_id"):
            _get_pa_for_link(conn, user.tenant_id, vals["processing_activity_id"])
        for k, what in (("owner_person_id", "owner"), ("reviewer_person_id", "reviewer")):
            if k in vals:
                _must_exist(conn, "people", user.tenant_id, vals[k], what)
        conn.execute(update(d).where(d.c.id == dpia_id, d.c.tenant_id == user.tenant_id).values(**vals))
    _log(user, "privacy.dpia_updated", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"], "fields": sorted(vals)})
    return {"ok": True}


@router.delete("/dpias/{dpia_id}")
@_safe("delete DPIA")
def delete_dpia(dpia_id: str, user: Principal = Depends(require("privacy", "delete"))):
    d = t("dpias")
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        _require_draft(cur, "deleted")
        conn.execute(delete(d).where(d.c.id == dpia_id, d.c.tenant_id == user.tenant_id))
    _log(user, "privacy.dpia_deleted", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"]})
    return {"ok": True}


@router.put("/dpias/{dpia_id}/answers")
@_safe("save DPIA answers")
def put_answers(dpia_id: str, body: AnswersIn, user: Principal = Depends(require("privacy", "edit"))):
    a, d = t("dpia_answers"), t("dpias")
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        _require_draft(cur)
        known = {r["question_key"] for r in _answers(conn, user.tenant_id, dpia_id)}
        now = now_iso()
        for ans in body.answers:
            if ans.question_key not in known:
                raise HTTPException(400, f"unknown question {ans.question_key!r} for this DPIA")
            _one_of("answer_choice", ans.answer_choice, pv.ANSWER_CHOICES)
            text_ = (ans.answer_text or "").strip() or None
            conn.execute(update(a).where(a.c.dpia_id == dpia_id, a.c.tenant_id == user.tenant_id,
                                         a.c.question_key == ans.question_key)
                         .values(answer_choice=ans.answer_choice, answer_text=text_,
                                 updated_by_user_id=user.user_id, updated_at=now))
        answers = _answers(conn, user.tenant_id, dpia_id)
        suggestion = catalog.suggest_screening({x["question_key"]: x["answer_choice"] for x in answers})
        conn.execute(update(d).where(d.c.id == dpia_id, d.c.tenant_id == user.tenant_id)
                     .values(screening_result=suggestion["result"]))
    _log(user, "privacy.dpia_answers_saved", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"], "count": len(body.answers),
          "screening_result": suggestion["result"]})
    return {"ok": True, "screening_suggestion": suggestion}


@router.post("/dpias/{dpia_id}/submit")
@_safe("submit DPIA")
def submit_dpia(dpia_id: str, user: Principal = Depends(require("privacy", "edit"))):
    d = t("dpias")
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        _require_draft(cur, "submitted")
        missing = [label for key, label in (("reviewer_person_id", "a reviewer"),
                                            ("risk_description", "a risk description"),
                                            ("inherent_risk", "the inherent risk"),
                                            ("residual_risk", "the residual risk"))
                   if not cur.get(key)]
        if missing:
            raise HTTPException(400, "before submitting, set " + ", ".join(missing))
        now = now_iso()
        conn.execute(update(d).where(d.c.id == dpia_id, d.c.tenant_id == user.tenant_id).values(
            status="IN_REVIEW", submitted_at=now, submitted_by_user_id=user.user_id))
        pv.notify(conn, tenant_id=user.tenant_id, person_id=cur["reviewer_person_id"],
                  type_="dpia_signoff", entity_type="dpia", entity_id=dpia_id,
                  title=f"DPIA awaiting your sign-off: {cur['reference']} v{cur['version']}",
                  body=f"\"{cur['title']}\" was submitted for review. Approve or reject it in "
                       "Data inventory → DPIAs.")
    _log(user, "privacy.dpia_submitted", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"]})
    return {"ok": True}


@router.post("/dpias/{dpia_id}/withdraw")
@_safe("withdraw DPIA")
def withdraw_dpia(dpia_id: str, user: Principal = Depends(require("privacy", "edit"))):
    d = t("dpias")
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        if cur["status"] != "IN_REVIEW":
            raise HTTPException(409, "only a DPIA in review can be withdrawn")
        conn.execute(update(d).where(d.c.id == dpia_id, d.c.tenant_id == user.tenant_id).values(
            status="DRAFT", submitted_at=None, submitted_by_user_id=None))
    _log(user, "privacy.dpia_withdrawn", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"]})
    return {"ok": True}


@router.post("/dpias/{dpia_id}/decide")
@_safe("decide DPIA")
def decide_dpia(dpia_id: str, body: DecideIn, user: Principal = Depends(require("privacy", "approve"))):
    _one_of("decision", body.decision, ("APPROVED", "REJECTED"))
    note = (body.note or "").strip() or None
    if body.decision == "REJECTED" and not note:
        raise HTTPException(400, "say why the DPIA is rejected")
    d = t("dpias")
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        if cur["status"] != "IN_REVIEW":
            raise HTTPException(409, "only a DPIA in review can be approved or rejected")
        signer = body.signed_off_by_person_id or _caller_person(conn, user)
        if body.decision == "APPROVED":
            if not signer:
                raise HTTPException(400, "choose who signs off (a person in People)")
            _must_exist(conn, "people", user.tenant_id, signer, "signer")
        else:
            signer = None
        answers = _answers(conn, user.tenant_id, dpia_id)
        digest = pv.content_hash(cur, answers)
        now = now_iso()
        vals = dict(status=body.decision, decided_at=now, decided_by_user_id=user.user_id,
                    decision_note=note, signed_off_by_person_id=signer, content_sha256=digest)
        if body.next_review_at is not None:
            vals["next_review_at"] = body.next_review_at
        superseded = None
        if body.decision == "APPROVED" and cur["supersedes_id"]:
            prev = _get_dpia(conn, user.tenant_id, cur["supersedes_id"], lock=True)
            if prev["status"] == "APPROVED":
                conn.execute(update(d).where(d.c.id == prev["id"], d.c.tenant_id == user.tenant_id)
                             .values(status="SUPERSEDED"))
                superseded = prev["id"]
        conn.execute(update(d).where(d.c.id == dpia_id, d.c.tenant_id == user.tenant_id).values(**vals))
        if body.decision == "APPROVED":
            webhooks.emit(conn, tenant_id=user.tenant_id, event_type="dpia.approved", data={
                "dpia_id": dpia_id, "reference": cur["reference"], "version": cur["version"],
                "kind": cur["kind"], "regime": cur["regime"], "decided_at": now,
                "content_sha256": digest, "supersedes_id": superseded})
        if cur["owner_person_id"]:
            pv.notify(conn, tenant_id=user.tenant_id, person_id=cur["owner_person_id"],
                      type_="dpia_decided", entity_type="dpia", entity_id=dpia_id,
                      title=f"DPIA {body.decision.lower()}: {cur['reference']} v{cur['version']}",
                      body=f"\"{cur['title']}\" was {body.decision.lower()}.")
    _log(user, "privacy.dpia_decided", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"], "decision": body.decision,
          "content_sha256": digest, "superseded_id": superseded})
    return {"ok": True, "content_sha256": digest, "superseded_id": superseded}


@router.post("/dpias/{dpia_id}/amend", status_code=201)
@_safe("amend DPIA")
def amend_dpia(dpia_id: str, body: AmendIn, user: Principal = Depends(require("privacy", "edit"))):
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(400, "say why the DPIA is being amended")
    d, a = t("dpias"), t("dpia_answers")
    new_id, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        if cur["status"] not in ("APPROVED", "REJECTED"):
            raise HTTPException(409, "only an approved or rejected DPIA can be amended; edit a draft directly")
        if not _is_head(conn, user.tenant_id, dpia_id):
            raise HTTPException(409, "this version has already been amended: open the latest version")
        copy = {k: cur[k] for k in ("reference", "kind", "title", "processing_activity_id",
                                    "project_description", "regime", "screening_result",
                                    "risk_description", "inherent_risk", "measures",
                                    "residual_risk", "dpo_consulted", "dpo_advice",
                                    "prior_consultation_required", "owner_person_id",
                                    "reviewer_person_id", "next_review_at")}
        try:
            with conn.begin_nested():
                conn.execute(insert(d).values(
                    id=new_id, tenant_id=user.tenant_id, version=cur["version"] + 1,
                    status="DRAFT", supersedes_id=dpia_id, amendment_reason=reason,
                    created_by_user_id=user.user_id, created_at=now, updated_at=now, **copy))
        except IntegrityError:
            raise HTTPException(409, "this version has already been amended: open the latest version")
        conn.execute(insert(a), [
            {"tenant_id": user.tenant_id, "dpia_id": new_id, "question_key": x["question_key"],
             "section": x["section"], "question_text": x["question_text"],
             "answer_choice": x["answer_choice"], "answer_text": x["answer_text"],
             "updated_by_user_id": x["updated_by_user_id"], "updated_at": now}
            for x in _answers(conn, user.tenant_id, dpia_id)])
        for table, col in (("dpia_evidence", "evidence_id"), ("dpia_risks", "risk_id"),
                           ("dpia_findings", "finding_id")):
            tb = t(table)
            for target in conn.execute(select(tb.c[col]).where(
                    tb.c.dpia_id == dpia_id, tb.c.tenant_id == user.tenant_id)).scalars():
                conn.execute(insert(tb).values(tenant_id=user.tenant_id, dpia_id=new_id,
                                               created_at=now, **{col: target}))
    _log(user, "privacy.dpia_amended", "dpia", new_id,
         {"reference": cur["reference"], "version": cur["version"] + 1, "supersedes_id": dpia_id})
    return {"id": new_id, "reference": cur["reference"], "version": cur["version"] + 1}


def _link_toggle(dpia_id: str, user: Principal, table: str, col: str, target_table: str,
                 target_id: str, what: str, *, attach: bool) -> dict:
    tb = t(table)
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        if attach:
            _must_exist(conn, target_table, user.tenant_id, target_id, what)
            # Additive, so allowed on a decided DPIA too: it is logged, and the content hash
            # (answers and fields) is unaffected.
            row = conn.execute(pg_insert(tb).values(
                tenant_id=user.tenant_id, dpia_id=dpia_id, created_at=now_iso(), **{col: target_id})
                .on_conflict_do_nothing().returning(tb.c.dpia_id)).first()
            if row is None:
                raise HTTPException(409, f"that {what} is already linked")
        else:
            _require_draft(cur, "unlinked from")
            conn.execute(delete(tb).where(tb.c.dpia_id == dpia_id, tb.c.tenant_id == user.tenant_id,
                                          tb.c[col] == target_id))
    _log(user, f"privacy.dpia_{what.replace(' ', '_')}_{'linked' if attach else 'unlinked'}", "dpia",
         dpia_id, {"reference": cur["reference"], "version": cur["version"], col: target_id})
    return {"ok": True}


@router.post("/dpias/{dpia_id}/evidence")
@_safe("attach DPIA evidence")
def attach_dpia_evidence(dpia_id: str, body: EvidenceLinkIn,
                         user: Principal = Depends(require("privacy", "edit"))):
    return _link_toggle(dpia_id, user, "dpia_evidence", "evidence_id", "evidence",
                        body.evidence_id, "evidence", attach=True)


@router.delete("/dpias/{dpia_id}/evidence/{evidence_id}")
@_safe("detach DPIA evidence")
def detach_dpia_evidence(dpia_id: str, evidence_id: str,
                         user: Principal = Depends(require("privacy", "edit"))):
    return _link_toggle(dpia_id, user, "dpia_evidence", "evidence_id", "evidence",
                        evidence_id, "evidence", attach=False)


@router.post("/dpias/{dpia_id}/risks")
@_safe("link DPIA risk")
def link_dpia_risk(dpia_id: str, body: RiskLinkIn, user: Principal = Depends(require("privacy", "edit"))):
    return _link_toggle(dpia_id, user, "dpia_risks", "risk_id", "risks", body.risk_id, "risk",
                        attach=True)


@router.delete("/dpias/{dpia_id}/risks/{risk_id}")
@_safe("unlink DPIA risk")
def unlink_dpia_risk(dpia_id: str, risk_id: str, user: Principal = Depends(require("privacy", "edit"))):
    return _link_toggle(dpia_id, user, "dpia_risks", "risk_id", "risks", risk_id, "risk",
                        attach=False)


@router.post("/dpias/{dpia_id}/findings", status_code=201)
@_safe("raise DPIA finding")
def raise_dpia_finding(dpia_id: str, body: DpiaFindingIn,
                       user: Principal = Depends(require("privacy", "edit"))):
    title = body.title.strip()
    if not title:
        raise HTTPException(400, "title cannot be empty")
    fid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        cur = _get_dpia(conn, user.tenant_id, dpia_id, lock=True)
        owner = body.owner_person_id or cur["owner_person_id"]
        _must_exist(conn, "people", user.tenant_id, owner, "owner")
        # Org-level finding (no assessment); dpia_findings makes its source read "privacy".
        ref = pv.insert_with_reference(conn, "findings", user.tenant_id, "PRV", dict(
            id=fid, tenant_id=user.tenant_id, title=title[:300],
            description=(body.description or "").strip() or None, kind="OBSERVATION",
            owner_person_id=owner, due_at=body.due_at, status="open", created_at=now,
            updated_at=now))
        conn.execute(insert(t("dpia_findings")).values(
            tenant_id=user.tenant_id, dpia_id=dpia_id, finding_id=fid, created_at=now))
    _log(user, "privacy.dpia_finding_raised", "dpia", dpia_id,
         {"reference": cur["reference"], "version": cur["version"], "finding_id": fid,
          "finding_reference": ref})
    return {"id": fid, "reference": ref}


@router.delete("/dpias/{dpia_id}/findings/{finding_id}")
@_safe("unlink DPIA finding")
def unlink_dpia_finding(dpia_id: str, finding_id: str,
                        user: Principal = Depends(require("privacy", "edit"))):
    return _link_toggle(dpia_id, user, "dpia_findings", "finding_id", "findings", finding_id,
                        "finding", attach=False)


@router.get("/dpias/{dpia_id}/export.pdf")
@_safe("DPIA pdf")
def dpia_pdf(dpia_id: str, user: Principal = Depends(require("privacy", "view")),
             conn=Depends(get_conn)):
    det = _dpia_full(conn, user.tenant_id, dpia_id)
    labels = det["section_labels"]
    body = [f"**Reference:** {_md(det['reference'])} v{det['version']} · **Kind:** {det['kind']} · "
            f"**Regime:** {det['regime']} · **Status:** {det['status'].replace('_', ' ')}", ""]
    if det["amendment_reason"]:
        body += [f"**Amends version {det['version'] - 1}:** {_md(det['amendment_reason'])}", ""]
    body += ["| Field | Record |", "|---|---|",
             f"| Processing activity | {_md(det['activity_reference'] and det['activity_reference'] + ' ' + (det['activity_name'] or ''))} |",
             f"| Project | {_md(det['project_description'])} |",
             f"| Owner | {_md(det['owner_name'])} |", f"| Reviewer | {_md(det['reviewer_name'])} |",
             f"| Screening result | {_md(det['screening_result'].replace('_', ' '))} |",
             f"| Inherent risk | {_md(det['inherent_risk'])} |",
             f"| Residual risk | {_md(det['residual_risk'])} |",
             f"| DPO consulted | {'yes' if det['dpo_consulted'] else 'no'} |",
             f"| Prior consultation required (GDPR Art. 36) | {'yes' if det['prior_consultation_required'] else 'no'} |",
             f"| Next review | {_md((det['next_review_at'] or '')[:10])} |", "",
             "## Risk description", "", det["risk_description"] or "—", "",
             "## Measures", "", det["measures"] or "—", "",
             "## DPO advice", "", det["dpo_advice"] or "—", ""]
    section = None
    for ans in det["answers"]:
        if ans["section"] != section:
            section = ans["section"]
            body += [f"## {labels.get(section, section.title())}", "", "| Question | Answer | Notes |",
                     "|---|---|---|"]
        body.append(f"| {_md(ans['question_text'])} | {_md(ans['answer_choice'])} | {_md(ans['answer_text'])} |")
    body.append("")
    for title, rows, fmt in (("Linked risks", det["risks"], lambda r: f"{r['reference'] or ''} {r['title']}"),
                             ("Linked evidence", det["evidence"], lambda r: r["title"]),
                             ("Findings", det["findings"], lambda r: f"{r['reference'] or ''} {r['title']} ({r['status']})")):
        body += [f"## {title}", ""]
        body += [f"- {_md(fmt(r))}" for r in rows] or ["None."]
        body.append("")
    body += ["## Sign-off", ""]
    if det["status"] in ("APPROVED", "REJECTED", "SUPERSEDED") and det["decided_at"]:
        body += ["| | |", "|---|---|",
                 f"| Decision | {_md('APPROVED' if det['status'] == 'SUPERSEDED' else det['status'])} |",
                 f"| Signed off by | {_md(det['signed_off_by_name'])} |",
                 f"| Recorded by | {_md(det['decided_by_name'])} |",
                 f"| Decided at | {_md(det['decided_at'])} |",
                 f"| Note | {_md(det['decision_note'])} |",
                 f"| Content SHA-256 | `{det['content_sha256']}` |", ""]
        if det["status"] == "SUPERSEDED":
            body += ["This version has been superseded by a later approved version.", ""]
    else:
        body += ["Not yet decided. This export is a working copy, not a signed-off DPIA.", ""]
    pdf = _pdf(conn, user.tenant_id, f"{det['kind']}: {det['title']}", body,
               det["status"], f"{det['reference']} v{det['version']}")
    _log(user, "privacy.report_exported", "dpia", dpia_id,
         {"report": "dpia", "format": "pdf", "reference": det["reference"], "version": det["version"]})
    return _pdf_response(pdf, f"{det['reference']}-v{det['version']}.pdf")


# ================================================================== rights requests

class RequestIn(StrictModel):
    regime: str
    request_type: str
    requester_name: str
    channel: str | None = None
    requester_email: str | None = None
    requester_phone: str | None = None
    requester_reference: str | None = None
    on_behalf_of: str | None = None
    identity_verified_at: IsoDate = None
    identity_verification_note: str | None = None
    processing_activity_id: str | None = None
    received_at: IsoDate = None
    assignee_person_id: str | None = None


class RequestPatch(StrictModel):
    request_type: str | None = None
    channel: str | None = None
    requester_name: str | None = None
    requester_email: str | None = None
    requester_phone: str | None = None
    requester_reference: str | None = None
    on_behalf_of: str | None = None
    identity_verified_at: IsoDate = None
    identity_verification_note: str | None = None
    processing_activity_id: str | None = None
    assignee_person_id: str | None = None
    status: str | None = None


class ExtendIn(StrictModel):
    extended_due_at: IsoDate
    reason: str


class NoteIn(StrictModel):
    body: str


class CompleteIn(StrictModel):
    outcome: str
    outcome_notes: str | None = None
    completed_at: IsoDate = None


class RejectIn(StrictModel):
    reason: str
    completed_at: IsoDate = None


def _get_rr(conn, tenant_id: str, rr_id: str, *, lock: bool = False) -> dict:
    rr = t("rights_requests")
    q = select(rr).where(rr.c.id == rr_id, rr.c.tenant_id == tenant_id)
    if lock:
        q = q.with_for_update()
    row = conn.execute(q).mappings().first()
    if row is None:
        raise HTTPException(404, "rights request not found")
    return dict(row)


def _event(conn, tenant_id: str, request_id: str, kind: str, user: Principal, *, body=None,
           from_status=None, to_status=None) -> None:
    conn.execute(insert(t("rights_request_events")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, request_id=request_id, kind=kind, body=body,
        from_status=from_status, to_status=to_status, actor_user_id=user.user_id,
        created_at=_event_ts()))


def _event_ts() -> str:
    # One PATCH can write STATUS, ASSIGNED and VERIFIED together: now_iso()'s whole seconds
    # would leave the timeline's order to the random id tie-break.
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _email(v: str | None) -> str | None:
    if v is None:
        return None
    v = v.strip().lower()
    if not _EMAIL.match(v):
        raise HTTPException(400, "requester email does not look like an email address")
    return v


def _closing_date(given: str | None, cur: dict) -> str:
    day = (given or pv.utc_today().isoformat())[:10]
    if day > pv.utc_today().isoformat():
        raise HTTPException(400, "the closing date cannot be in the future")
    if day < cur["received_at"][:10]:
        raise HTTPException(400, "the closing date cannot be before the request was received")
    return day


def _rr_audit(cur: dict, **extra) -> dict:
    """What activity_log may hold about a request: never the requester's identity."""
    return {"reference": cur["reference"], "regime": cur["regime"], **extra}


def _notify_assignee(conn, tenant_id: str, row: dict, due: str) -> None:
    if not row.get("assignee_person_id"):
        return
    pv.notify(conn, tenant_id=tenant_id, person_id=row["assignee_person_id"],
              type_="rights_request_assigned", entity_type="rights_request", entity_id=row["id"],
              title=f"Rights request {row['reference']} assigned to you",
              body=f"{row['request_type']} ({row['regime']}), due {due}.")


def _rr_list_stmt(tenant_id: str):
    rr, ppl, pa = t("rights_requests"), t("people"), t("processing_activities")
    return (select(rr, ppl.c.full_name.label("assignee_name"),
                   pa.c.reference.label("activity_reference"), pa.c.name.label("activity_name"))
            .select_from(rr.outerjoin(ppl, and_(ppl.c.id == rr.c.assignee_person_id,
                                                ppl.c.tenant_id == rr.c.tenant_id))
                         .outerjoin(pa, and_(pa.c.id == rr.c.processing_activity_id,
                                             pa.c.tenant_id == rr.c.tenant_id)))
            .where(rr.c.tenant_id == tenant_id))


def _rr_rows(conn, tenant_id: str, *, status=None, regime=None, assignee=None, overdue=False,
             due_within=None, q=None, received_from=None, received_to=None) -> list[dict]:
    rr = t("rights_requests")
    stmt = _rr_list_stmt(tenant_id)
    wanted = [s.strip().upper() for s in (status or "").split(",") if s.strip()]
    if wanted:
        expanded: set[str] = set()
        for s in wanted:
            if s == "ACTIVE":
                expanded |= set(pv.OPEN_STATUSES)
            elif s == "CLOSED":
                expanded |= set(pv.CLOSED_STATUSES)
            elif s in pv.RR_STATUSES:
                expanded.add(s)
            else:
                raise HTTPException(400, f"status must be one of {', '.join(pv.RR_STATUSES)}, "
                                         "active or closed")
        stmt = stmt.where(rr.c.status.in_(sorted(expanded)))
    _one_of("regime", regime, pv.REGIMES)
    if regime:
        stmt = stmt.where(rr.c.regime == regime)
    if assignee == "none":
        stmt = stmt.where(rr.c.assignee_person_id.is_(None))
    elif assignee:
        stmt = stmt.where(rr.c.assignee_person_id == assignee)
    if received_from:
        stmt = stmt.where(func.substr(rr.c.received_at, 1, 10) >= received_from[:10])
    if received_to:
        stmt = stmt.where(func.substr(rr.c.received_at, 1, 10) <= received_to[:10])
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(*(func.lower(func.coalesce(c, "")).like(like) for c in (
            rr.c.reference, rr.c.requester_name, rr.c.requester_email, rr.c.request_type,
            rr.c.requester_reference))))
    today = pv.utc_today()
    rows = []
    for r in conn.execute(stmt).mappings():
        row = {**dict(r), **pv.derive(dict(r), today)}
        if overdue and not row["overdue"]:
            continue
        if due_within is not None and (row["days_left"] is None or row["days_left"] > due_within):
            continue
        rows.append(row)
    # Open first, soonest effective due date first; closed after, latest closed first.
    open_rows = sorted((r for r in rows if r["status"] in pv.OPEN_STATUSES),
                       key=lambda r: (r["effective_due"], r["reference"]))
    closed = sorted((r for r in rows if r["status"] not in pv.OPEN_STATUSES),
                    key=lambda r: (r["completed_at"] or "", r["reference"]), reverse=True)
    return open_rows + closed


@router.get("/rights-requests")
@_safe("list rights requests")
def list_requests(status: str | None = Query(None), regime: str | None = Query(None),
                  assignee: str | None = Query(None), overdue: bool = Query(False),
                  due_within: int | None = Query(None, ge=0, le=365), q: str | None = Query(None),
                  user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    return _rr_rows(conn, user.tenant_id, status=status, regime=regime, assignee=assignee,
                    overdue=overdue, due_within=due_within, q=q)


@router.get("/rights-requests/due-preview")
@_safe("rights request due preview")
def due_preview(regime: str = Query(...), received_at: str | None = Query(None),
                user: Principal = Depends(require("privacy", "view"))):
    _one_of("regime", regime, pv.REGIMES)
    received = (received_at or pv.utc_today().isoformat())[:10]
    try:
        pv.as_date(received)
    except ValueError:
        raise HTTPException(400, "received date must be YYYY-MM-DD")
    with engine.begin() as conn:
        pol = pv.effective_policy(regime, pv.ensure_policies(conn, user.tenant_id))
    due = pv.due_date(received, pol["due_days"])
    return {"regime": regime, "received_at": received, "due_at": due, **pol,
            "latest_extension": pv.latest_extension(due, pol["max_extension_days"])}


@router.post("/rights-requests", status_code=201)
@_safe("log rights request")
def create_request(body: RequestIn, user: Principal = Depends(require("privacy", "add"))):
    vals = _norm(body.model_dump())
    _not_blank(vals, "regime", "request_type", "requester_name")
    _one_of("regime", vals["regime"], pv.REGIMES)
    vals["requester_email"] = _email(vals.get("requester_email"))
    received = (vals.pop("received_at", None) or pv.utc_today().isoformat())[:10]
    if received > pv.utc_today().isoformat():
        raise HTTPException(400, "the received date cannot be in the future")
    rid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        _must_exist(conn, "people", user.tenant_id, vals.get("assignee_person_id"), "assignee")
        if vals.get("processing_activity_id"):
            _get_pa_for_link(conn, user.tenant_id, vals["processing_activity_id"])
        pol = pv.effective_policy(vals["regime"], pv.ensure_policies(conn, user.tenant_id))
        due = pv.due_date(received, pol["due_days"])
        ref = pv.insert_with_reference(conn, "rights_requests", user.tenant_id, "DSR", dict(
            id=rid, tenant_id=user.tenant_id, received_at=received, due_at=due, status="OPEN",
            created_by_user_id=user.user_id, created_at=now, updated_at=now, **vals))
        _event(conn, user.tenant_id, rid, "CREATED", user, to_status="OPEN",
               body=f"Logged{(' via ' + vals['channel']) if vals.get('channel') else ''}; received "
                    f"{received}, due {due} ({pol['due_days']} days under {vals['regime']}).")
        if vals.get("identity_verified_at"):
            _event(conn, user.tenant_id, rid, "VERIFIED", user, body="Identity verified.")
        _notify_assignee(conn, user.tenant_id, {"id": rid, "reference": ref, **vals}, due)
    _log(user, "privacy.request_created", "rights_request", rid,
         {"reference": ref, "regime": vals["regime"], "due_at": due})
    return {"id": rid, "reference": ref, "due_at": due}


RR_COLUMNS = ["reference", "received", "regime", "request_type", "channel", "status", "outcome",
              "due", "extended_due", "effective_due", "closed", "on_time", "days_to_close",
              "assignee", "processing_activity", "identity_verified"]


def _rr_report(conn, tenant_id: str, regime, received_from, received_to) -> tuple[list[dict], dict]:
    for v, name in ((received_from, "from"), (received_to, "to")):
        if v:
            try:
                pv.as_date(v)
            except ValueError:
                raise HTTPException(400, f"{name} must be YYYY-MM-DD")
    rows = _rr_rows(conn, tenant_id, regime=regime, received_from=received_from,
                    received_to=received_to)
    stats = pv.sla_stats(rows)
    out = []
    for r in rows:
        days = None
        if r["completed_at"]:
            days = (pv.as_date(r["completed_at"]) - pv.as_date(r["received_at"])).days
        on_time = "" if r["closed_on_time"] is None else ("yes" if r["closed_on_time"] else "no")
        if r["overdue"]:
            on_time = "overdue"
        out.append({
            "reference": r["reference"], "received": r["received_at"][:10], "regime": r["regime"],
            "request_type": r["request_type"], "channel": r["channel"], "status": r["status"],
            "outcome": r["outcome"], "due": r["due_at"][:10],
            "extended_due": (r["extended_due_at"] or "")[:10], "effective_due": r["effective_due"],
            "closed": (r["completed_at"] or "")[:10], "on_time": on_time,
            "days_to_close": "" if days is None else days, "assignee": r["assignee_name"],
            "processing_activity": r["activity_reference"],
            "identity_verified": "yes" if r["identity_verified_at"] else "no",
        })
    return out, stats


@router.get("/rights-requests/report.csv")
@_safe("rights request csv")
def requests_csv(regime: str | None = Query(None), received_from: str | None = Query(None, alias="from"),
                 received_to: str | None = Query(None, alias="to"),
                 user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    rows, stats = _rr_report(conn, user.tenant_id, regime, received_from, received_to)
    _log(user, "privacy.report_exported", "rights_request", None,
         {"report": "rights_requests", "format": "csv", "regime": regime, "from": received_from,
          "to": received_to, "rows": len(rows)})
    return _csv_response(RR_COLUMNS, rows, f"rights-requests-{pv.utc_today().isoformat()}.csv")


@router.get("/rights-requests/report.pdf")
@_safe("rights request pdf")
def requests_pdf(regime: str | None = Query(None), received_from: str | None = Query(None, alias="from"),
                 received_to: str | None = Query(None, alias="to"),
                 user: Principal = Depends(require("privacy", "view")), conn=Depends(get_conn)):
    rows, stats = _rr_report(conn, user.tenant_id, regime, received_from, received_to)
    today = pv.utc_today().isoformat()
    scope = [f"regime {regime}" if regime else "every regime"]
    if received_from or received_to:
        scope.append(f"received {received_from or '…'} to {received_to or '…'}")
    pct = "—" if stats["on_time_pct"] is None else f"{stats['on_time_pct']}%"
    median = "—" if stats["median_days_to_close"] is None else f"{stats['median_days_to_close']} days"
    body = [f"Generated {today}. Scope: {', '.join(scope)}. Requester identities are not included.", "",
            "| Measure | Value |", "|---|---|",
            f"| Requests | {stats['total']} |", f"| Open | {stats['open']} |",
            f"| Open and overdue | {stats['overdue']} |", f"| Closed | {stats['closed']} |",
            f"| Closed on time | {stats['closed_on_time']} ({pct}) |",
            f"| Median days to close | {median} |", ""]
    if rows:
        body += ["| Ref | Received | Regime | Type | Status | Due | Closed | On time | Assignee |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            body.append(f"| {_md(r['reference'])} | {_md(r['received'])} | {_md(r['regime'])} | "
                        f"{_md(r['request_type'])} | {_md(r['status'])} | {_md(r['effective_due'])} | "
                        f"{_md(r['closed'])} | {_md(r['on_time'])} | {_md(r['assignee'])} |")
    else:
        body.append("No rights requests in scope.")
    pdf = _pdf(conn, user.tenant_id, "Data-subject rights requests register", body, "REPORT", today)
    _log(user, "privacy.report_exported", "rights_request", None,
         {"report": "rights_requests", "format": "pdf", "regime": regime, "from": received_from,
          "to": received_to, "rows": len(rows)})
    return _pdf_response(pdf, f"rights-requests-{today}.pdf")


@router.get("/rights-requests/{rr_id}")
@_safe("rights request detail")
def request_detail(rr_id: str, user: Principal = Depends(require("privacy", "view")),
                   conn=Depends(get_conn)):
    tid = user.tenant_id
    rr = t("rights_requests")
    row = conn.execute(_rr_list_stmt(tid).where(rr.c.id == rr_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "rights request not found")
    out = {**dict(row), **pv.derive(dict(row))}
    ev, users = t("rights_request_events"), t("users")
    out["timeline"] = [dict(r) for r in conn.execute(
        select(ev.c.id, ev.c.kind, ev.c.body, ev.c.from_status, ev.c.to_status, ev.c.created_at,
               users.c.full_name.label("actor_name"))
        .select_from(ev.outerjoin(users, users.c.id == ev.c.actor_user_id))
        .where(ev.c.request_id == rr_id, ev.c.tenant_id == tid)
        .order_by(ev.c.created_at, ev.c.id)).mappings()]
    re_, e = t("rights_request_evidence"), t("evidence")
    out["evidence"] = [dict(r) for r in conn.execute(
        select(e.c.id, e.c.title, e.c.evidence_type, e.c.valid_until)
        .join(re_, and_(re_.c.evidence_id == e.c.id, re_.c.tenant_id == e.c.tenant_id))
        .where(re_.c.request_id == rr_id, re_.c.tenant_id == tid).order_by(e.c.title)).mappings()]
    with engine.begin() as wconn:
        pol = pv.effective_policy(out["regime"], pv.ensure_policies(wconn, tid))
    out["policy"] = pol
    out["latest_extension"] = pv.latest_extension(out["due_at"], pol["max_extension_days"])
    return out


@router.patch("/rights-requests/{rr_id}")
@_safe("update rights request")
def update_request(rr_id: str, body: RequestPatch,
                   user: Principal = Depends(require("privacy", "edit"))):
    vals = _norm(body.model_dump(exclude_unset=True))
    if not vals:
        return {"ok": True}
    _not_blank(vals, "request_type", "requester_name", "status")
    if "requester_email" in vals:
        vals["requester_email"] = _email(vals["requester_email"])
    rr = t("rights_requests")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id, lock=True)
        if cur["status"] in pv.CLOSED_STATUSES:
            raise HTTPException(409, "this request is closed; add a note instead")
        new_status = vals.get("status")
        if new_status is not None and new_status != cur["status"]:
            if new_status not in ("OPEN", "IN_PROGRESS"):
                raise HTTPException(400, "use Extend, Complete or Reject for that status change")
            if cur["status"] == "EXTENDED":
                raise HTTPException(409, "an extended request stays extended until it is completed or rejected")
        if "assignee_person_id" in vals:
            _must_exist(conn, "people", user.tenant_id, vals["assignee_person_id"], "assignee")
        if vals.get("processing_activity_id"):
            _get_pa_for_link(conn, user.tenant_id, vals["processing_activity_id"])
        conn.execute(update(rr).where(rr.c.id == rr_id, rr.c.tenant_id == user.tenant_id).values(**vals))
        if new_status is not None and new_status != cur["status"]:
            _event(conn, user.tenant_id, rr_id, "STATUS", user, from_status=cur["status"],
                   to_status=new_status, body=f"Status changed to {new_status.replace('_', ' ').lower()}.")
        if "assignee_person_id" in vals and vals["assignee_person_id"] != cur["assignee_person_id"]:
            name = _person_name(conn, user.tenant_id, vals["assignee_person_id"])
            _event(conn, user.tenant_id, rr_id, "ASSIGNED", user,
                   body=f"Assigned to {name}." if name else "Unassigned.")
            _notify_assignee(conn, user.tenant_id, {**cur, **vals}, pv.effective_due(cur))
        if vals.get("identity_verified_at") and not cur["identity_verified_at"]:
            _event(conn, user.tenant_id, rr_id, "VERIFIED", user, body="Identity verified.")
    _log(user, "privacy.request_updated", "rights_request", rr_id,
         _rr_audit(cur, fields=sorted(vals), status=vals.get("status", cur["status"])))
    return {"ok": True}


@router.post("/rights-requests/{rr_id}/extend")
@_safe("extend rights request")
def extend_request(rr_id: str, body: ExtendIn, user: Principal = Depends(require("privacy", "edit"))):
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(400, "say why the deadline is extended")
    if not body.extended_due_at:
        raise HTTPException(400, "choose the new due date")
    new_due = body.extended_due_at[:10]
    rr = t("rights_requests")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id, lock=True)
        if cur["status"] not in pv.OPEN_STATUSES:
            raise HTTPException(409, "a closed request cannot be extended")
        pol = pv.effective_policy(cur["regime"], pv.ensure_policies(conn, user.tenant_id))
        if pol["max_extension_days"] <= 0:
            raise HTTPException(409, f"the {cur['regime']} deadline policy allows no extension")
        latest = pv.latest_extension(cur["due_at"], pol["max_extension_days"])
        if new_due <= pv.effective_due(cur):
            raise HTTPException(400, "the new due date must be after the current one")
        if new_due > latest:
            raise HTTPException(400, f"the {cur['regime']} policy allows an extension up to {latest} "
                                     f"({pol['max_extension_days']} days after the original due date)")
        conn.execute(update(rr).where(rr.c.id == rr_id, rr.c.tenant_id == user.tenant_id).values(
            status="EXTENDED", extended_due_at=new_due, extension_reason=reason))
        _event(conn, user.tenant_id, rr_id, "EXTENDED", user, from_status=cur["status"],
               to_status="EXTENDED", body=f"Due date extended to {new_due}: {reason}")
    _log(user, "privacy.request_extended", "rights_request", rr_id,
         _rr_audit(cur, extended_due_at=new_due))
    return {"ok": True, "extended_due_at": new_due}


@router.post("/rights-requests/{rr_id}/notes", status_code=201)
@_safe("rights request note")
def add_note(rr_id: str, body: NoteIn, user: Principal = Depends(require("privacy", "edit"))):
    text_ = body.body.strip()
    if not text_:
        raise HTTPException(400, "the note is empty")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id)
        _event(conn, user.tenant_id, rr_id, "NOTE", user, body=text_[:5000])
    _log(user, "privacy.request_note_added", "rights_request", rr_id, _rr_audit(cur))
    return {"ok": True}


@router.post("/rights-requests/{rr_id}/complete")
@_safe("complete rights request")
def complete_request(rr_id: str, body: CompleteIn,
                     user: Principal = Depends(require("privacy", "edit"))):
    _one_of("outcome", body.outcome, pv.OUTCOMES)
    rr = t("rights_requests")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id, lock=True)
        if cur["status"] not in pv.OPEN_STATUSES:
            raise HTTPException(409, "this request is already closed")
        day = _closing_date(body.completed_at, cur)
        conn.execute(update(rr).where(rr.c.id == rr_id, rr.c.tenant_id == user.tenant_id).values(
            status="COMPLETED", outcome=body.outcome,
            outcome_notes=(body.outcome_notes or "").strip() or None, completed_at=day,
            closed_by_user_id=user.user_id))
        _event(conn, user.tenant_id, rr_id, "STATUS", user, from_status=cur["status"],
               to_status="COMPLETED",
               body=f"Completed on {day}: {body.outcome.replace('_', ' ').lower()}.")
    on_time = day <= pv.effective_due(cur)
    _log(user, "privacy.request_completed", "rights_request", rr_id,
         _rr_audit(cur, outcome=body.outcome, on_time=on_time))
    return {"ok": True, "on_time": on_time}


@router.post("/rights-requests/{rr_id}/reject")
@_safe("reject rights request")
def reject_request(rr_id: str, body: RejectIn, user: Principal = Depends(require("privacy", "edit"))):
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(400, "say why the request is rejected")
    rr = t("rights_requests")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id, lock=True)
        if cur["status"] not in pv.OPEN_STATUSES:
            raise HTTPException(409, "this request is already closed")
        day = _closing_date(body.completed_at, cur)
        conn.execute(update(rr).where(rr.c.id == rr_id, rr.c.tenant_id == user.tenant_id).values(
            status="REJECTED", rejection_reason=reason, completed_at=day,
            closed_by_user_id=user.user_id))
        _event(conn, user.tenant_id, rr_id, "STATUS", user, from_status=cur["status"],
               to_status="REJECTED", body=f"Rejected on {day}: {reason}")
    _log(user, "privacy.request_rejected", "rights_request", rr_id, _rr_audit(cur))
    return {"ok": True}


@router.post("/rights-requests/{rr_id}/evidence")
@_safe("attach rights request evidence")
def attach_request_evidence(rr_id: str, body: EvidenceLinkIn,
                            user: Principal = Depends(require("privacy", "edit"))):
    tb = t("rights_request_evidence")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id)
        _must_exist(conn, "evidence", user.tenant_id, body.evidence_id, "evidence")
        row = conn.execute(pg_insert(tb).values(
            tenant_id=user.tenant_id, request_id=rr_id, evidence_id=body.evidence_id,
            created_at=now_iso()).on_conflict_do_nothing().returning(tb.c.request_id)).first()
        if row is None:
            raise HTTPException(409, "that evidence is already attached")
    _log(user, "privacy.request_evidence_linked", "rights_request", rr_id,
         _rr_audit(cur, evidence_id=body.evidence_id))
    return {"ok": True}


@router.delete("/rights-requests/{rr_id}/evidence/{evidence_id}")
@_safe("detach rights request evidence")
def detach_request_evidence(rr_id: str, evidence_id: str,
                            user: Principal = Depends(require("privacy", "edit"))):
    tb = t("rights_request_evidence")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id)
        conn.execute(delete(tb).where(tb.c.request_id == rr_id, tb.c.tenant_id == user.tenant_id,
                                      tb.c.evidence_id == evidence_id))
    _log(user, "privacy.request_evidence_unlinked", "rights_request", rr_id,
         _rr_audit(cur, evidence_id=evidence_id))
    return {"ok": True}


@router.delete("/rights-requests/{rr_id}")
@_safe("delete rights request")
def delete_request(rr_id: str, user: Principal = Depends(require("privacy", "delete"))):
    rr = t("rights_requests")
    with engine.begin() as conn:
        cur = _get_rr(conn, user.tenant_id, rr_id, lock=True)
        conn.execute(delete(rr).where(rr.c.id == rr_id, rr.c.tenant_id == user.tenant_id))
    _log(user, "privacy.request_deleted", "rights_request", rr_id, {"reference": cur["reference"]})
    return {"ok": True}


# ================================================================== deadline policies

class PolicyIn(StrictModel):
    due_days: int
    max_extension_days: int
    reminder_days_before: int


@router.get("/deadline-policies")
@_safe("deadline policies")
def get_policies(user: Principal = Depends(require("privacy", "view"))):
    with engine.begin() as conn:
        pols = pv.ensure_policies(conn, user.tenant_id)
    out = {r: {k: pols[r][k] for k in ("due_days", "max_extension_days", "reminder_days_before",
                                       "updated_at")} for r in pv.POLICY_REGIMES}
    out["BOTH"] = pv.effective_policy("BOTH", pols)
    out["defaults"] = pv.DEFAULT_POLICIES
    return out


@router.put("/deadline-policies/{regime}")
@_safe("update deadline policy")
def put_policy(regime: str, body: PolicyIn, user: Principal = Depends(require("privacy", "approve"))):
    if regime not in pv.POLICY_REGIMES:
        raise HTTPException(404, "regime must be GDPR or DPDP (BOTH follows the stricter of the two)")
    if not 1 <= body.due_days <= 365:
        raise HTTPException(400, "due days must be between 1 and 365")
    if not 0 <= body.max_extension_days <= 365:
        raise HTTPException(400, "extension days must be between 0 and 365")
    if not 0 <= body.reminder_days_before <= 60:
        raise HTTPException(400, "reminder days must be between 0 and 60")
    pol = t("privacy_deadline_policies")
    with engine.begin() as conn:
        before = pv.ensure_policies(conn, user.tenant_id)[regime]
        conn.execute(update(pol).where(pol.c.tenant_id == user.tenant_id, pol.c.regime == regime)
                     .values(due_days=body.due_days, max_extension_days=body.max_extension_days,
                             reminder_days_before=body.reminder_days_before,
                             updated_by_user_id=user.user_id, updated_at=now_iso()))
    _log(user, "privacy.deadline_policy_changed", "privacy_deadline_policy", None, {
        "regime": regime,
        "before": {k: before[k] for k in ("due_days", "max_extension_days", "reminder_days_before")},
        "after": body.model_dump()})
    return {"ok": True}
