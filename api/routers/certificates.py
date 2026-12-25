"""#68 — certificates, licences and subscriptions, linked to the assets and data they support.

  • One table for TLS certificates, software licences, subscriptions and "other", told apart by
    `kind`. The expiry badge comes from `api.domain.certificates.badge` on every read.
  • Renewal never edits a record in place: it creates the successor and marks the old one
    RENEWED, so the history an auditor asks for ("show me last year's certificate") survives.
  • Links point at `assets` (applications, systems, services) and `data_items`; the asset drawer
    reads them back through `GET /certificates?asset_id=`.
  • 90/60/30/0-day alerts are raised by `api.jobs.certificate_expiry`, not here.

Every query filters on the caller's tenant even though RLS would too (defence in depth). A link
target from another tenant is a 400 "… not found in this organisation", registers.py's rule.
"""

from __future__ import annotations

import csv
import functools
import inspect
import io
import re
import uuid
from decimal import Decimal

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import Field
from sqlalchemy import and_, delete, exists, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core import activity, storage
from api.core.auth import Principal
from api.core.config import settings
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import IsoDate, StrictModel, now_iso
from api.domain import certificates as certs
from api.rendering.filenames import attachment, content_disposition

router = APIRouter(prefix="/certificates", tags=["certificates"])

KIND_LABEL = {"TLS_CERTIFICATE": "TLS certificate", "SOFTWARE_LICENSE": "Software licence",
              "SUBSCRIPTION": "Subscription", "OTHER": "Other"}
BADGE_LABEL = {"expired": "Expired", "expiring_30": "Expiring ≤30d", "expiring_60": "Expiring ≤60d",
               "expiring_90": "Expiring ≤90d", "valid": "Valid", "no_expiry": "No expiry",
               "renewed": "Renewed", "retired": "Retired"}
REPORT_WINDOWS = {"30": 30, "60": 60, "90": 90, "all": None}
_CURRENCY = re.compile(r"^[A-Z]{3}$")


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


# ------------------------------------------------------------------ request bodies

class CertificateIn(StrictModel):
    name: str
    kind: str
    issuer_vendor: str | None = None
    vendor_third_party_id: str | None = None
    version: str | None = None
    reference: str | None = None
    common_name: str | None = None
    subject_alt_names: list[str] = Field(default_factory=list)
    seats: int | None = None
    start_date: IsoDate = None
    expiry_date: IsoDate = None
    renewal_owner_person_id: str | None = None
    lifecycle_status: str = "ACTIVE"
    auto_renew: bool = False
    cost_amount: Decimal | None = None
    cost_currency: str | None = None
    notes: str | None = None
    # Optional links made in the same transaction as the record.
    asset_ids: list[str] = Field(default_factory=list)
    data_item_ids: list[str] = Field(default_factory=list)


class CertificatePatch(StrictModel):
    """`file_id`, `renewed_by_id` and `created_by_user_id` are deliberately not on the wire: the
    file and renew endpoints own the first two, and the third is who created it."""
    name: str | None = None
    kind: str | None = None
    issuer_vendor: str | None = None
    vendor_third_party_id: str | None = None
    version: str | None = None
    reference: str | None = None
    common_name: str | None = None
    subject_alt_names: list[str] | None = None
    seats: int | None = None
    start_date: IsoDate = None
    expiry_date: IsoDate = None
    renewal_owner_person_id: str | None = None
    lifecycle_status: str | None = None
    auto_renew: bool | None = None
    cost_amount: Decimal | None = None
    cost_currency: str | None = None
    notes: str | None = None


class RenewIn(StrictModel):
    """Overrides for the successor. Anything not sent is copied from the record being renewed."""
    name: str | None = None
    issuer_vendor: str | None = None
    vendor_third_party_id: str | None = None
    version: str | None = None
    reference: str | None = None
    common_name: str | None = None
    subject_alt_names: list[str] | None = None
    seats: int | None = None
    start_date: IsoDate = None
    expiry_date: IsoDate = None
    renewal_owner_person_id: str | None = None
    auto_renew: bool | None = None
    cost_amount: Decimal | None = None
    cost_currency: str | None = None
    notes: str | None = None


# ------------------------------------------------------------------ helpers

def _norm(vals: dict) -> dict:
    """Blank strings → None, so a cleared form field clears the column instead of storing ""."""
    out = {}
    for k, v in vals.items():
        if isinstance(v, str):
            v = v.strip() or None
        out[k] = v
    if "subject_alt_names" in out:
        sans = out["subject_alt_names"] or []
        out["subject_alt_names"] = list(dict.fromkeys(s.strip() for s in sans if s and s.strip()))
    if out.get("cost_currency"):
        out["cost_currency"] = out["cost_currency"].upper()
    return out


def _validate(vals: dict, merged: dict) -> None:
    for k in ("name", "kind", "lifecycle_status", "auto_renew"):
        if k in vals and vals[k] is None:
            raise HTTPException(400, f"{k.replace('_', ' ')} cannot be empty")
    if vals.get("kind") and vals["kind"] not in certs.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(certs.KINDS)}")
    if "lifecycle_status" in vals:
        if vals["lifecycle_status"] not in ("ACTIVE", "RETIRED"):
            raise HTTPException(400, "status must be ACTIVE or RETIRED — use Renew to mark a "
                                     "record renewed")
    if vals.get("seats") is not None and vals["seats"] < 0:
        raise HTTPException(400, "seats cannot be negative")
    if vals.get("cost_amount") is not None:
        if vals["cost_amount"] < 0:
            raise HTTPException(400, "cost cannot be negative")
        if abs(vals["cost_amount"]) >= Decimal("10000000000"):
            raise HTTPException(400, "cost is too large")
    if vals.get("cost_currency") and not _CURRENCY.match(vals["cost_currency"]):
        raise HTTPException(400, "currency must be a three-letter ISO code, e.g. INR or USD")
    start, end = merged.get("start_date"), merged.get("expiry_date")
    if start and end and start[:10] > end[:10]:
        raise HTTPException(400, "start date must be on or before the expiry date")


def _must_exist(conn, table: str, tenant_id: str, rid: str | None, what: str) -> None:
    if rid is None:
        return
    tb = t(table)
    if conn.execute(select(tb.c.id).where(tb.c.id == rid, tb.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, f"{what} not found in this organisation")


def _check_refs(conn, tenant_id: str, vals: dict) -> None:
    if "renewal_owner_person_id" in vals:
        _must_exist(conn, "people", tenant_id, vals["renewal_owner_person_id"], "renewal owner")
    if "vendor_third_party_id" in vals:
        _must_exist(conn, "third_parties", tenant_id, vals["vendor_third_party_id"], "vendor")


def _get(conn, tenant_id: str, cert_id: str, *, lock: bool = False) -> dict:
    cl = t("certificates_licenses")
    q = select(cl).where(cl.c.id == cert_id, cl.c.tenant_id == tenant_id)
    if lock:
        q = q.with_for_update()
    row = conn.execute(q).mappings().first()
    if row is None:
        raise HTTPException(404, "certificate or licence not found")
    return dict(row)


def _link_assets(conn, tenant_id: str, cert_id: str, asset_ids: list[str]) -> None:
    for aid in dict.fromkeys(asset_ids):
        _must_exist(conn, "assets", tenant_id, aid, "asset")
        conn.execute(pg_insert(t("certificate_assets")).values(
            tenant_id=tenant_id, certificate_id=cert_id, asset_id=aid, created_at=now_iso())
            .on_conflict_do_nothing())


def _link_data_items(conn, tenant_id: str, cert_id: str, item_ids: list[str]) -> None:
    for did in dict.fromkeys(item_ids):
        _must_exist(conn, "data_items", tenant_id, did, "data item")
        conn.execute(pg_insert(t("certificate_data_items")).values(
            tenant_id=tenant_id, certificate_id=cert_id, data_item_id=did, created_at=now_iso())
            .on_conflict_do_nothing())


def _list_stmt(tenant_id: str):
    cl, ppl, tp = t("certificates_licenses"), t("people"), t("third_parties")
    ca, cd = t("certificate_assets"), t("certificate_data_items")
    # The linked ids ride along (not just counts) so the data inventory can show each item's
    # certificates from one list call; array_agg is NULL for no rows, _decorate maps it to [].
    asset_ids = (select(func.array_agg(ca.c.asset_id))
                 .where(ca.c.certificate_id == cl.c.id, ca.c.tenant_id == tenant_id)
                 .scalar_subquery())
    data_ids = (select(func.array_agg(cd.c.data_item_id))
                .where(cd.c.certificate_id == cl.c.id, cd.c.tenant_id == tenant_id)
                .scalar_subquery())
    return (select(cl, ppl.c.full_name.label("renewal_owner_name"),
                   tp.c.name.label("vendor_name"),
                   asset_ids.label("asset_ids"), data_ids.label("data_item_ids"))
            .select_from(cl)
            .outerjoin(ppl, and_(ppl.c.id == cl.c.renewal_owner_person_id,
                                 ppl.c.tenant_id == cl.c.tenant_id))
            .outerjoin(tp, and_(tp.c.id == cl.c.vendor_third_party_id,
                                tp.c.tenant_id == cl.c.tenant_id))
            .where(cl.c.tenant_id == tenant_id))


def _decorate(row: dict, today) -> dict:
    out = dict(row)
    out["badge"] = certs.badge(row["lifecycle_status"], row["expiry_date"], today)
    out["days_left"] = certs.days_left(row["expiry_date"], today)
    out["asset_ids"] = sorted(row.get("asset_ids") or [])
    out["data_item_ids"] = sorted(row.get("data_item_ids") or [])
    out["asset_count"], out["data_item_count"] = len(out["asset_ids"]), len(out["data_item_ids"])
    out["linked_count"] = out["asset_count"] + out["data_item_count"]
    return out


def _sort_key(r: dict):
    # Soonest expiry first; perpetual records after every dated one; then by name.
    return (r["expiry_date"] is None, (r["expiry_date"] or "")[:10], r["name"].lower())


def _query_rows(conn, tenant_id: str, *, kind=None, badge=None, owner_person_id=None,
                asset_id=None, data_item_id=None, vendor_id=None, expiring_within=None,
                q=None) -> list[dict]:
    cl, ca, cd = t("certificates_licenses"), t("certificate_assets"), t("certificate_data_items")
    stmt = _list_stmt(tenant_id)
    if kind:
        stmt = stmt.where(cl.c.kind == kind)
    if owner_person_id:
        stmt = stmt.where(cl.c.renewal_owner_person_id == owner_person_id)
    if vendor_id:
        stmt = stmt.where(cl.c.vendor_third_party_id == vendor_id)
    if asset_id:
        stmt = stmt.where(exists().where(ca.c.certificate_id == cl.c.id, ca.c.asset_id == asset_id,
                                         ca.c.tenant_id == tenant_id))
    if data_item_id:
        stmt = stmt.where(exists().where(cd.c.certificate_id == cl.c.id,
                                         cd.c.data_item_id == data_item_id,
                                         cd.c.tenant_id == tenant_id))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(*(func.lower(func.coalesce(c, "")).like(like) for c in (
            cl.c.name, cl.c.issuer_vendor, cl.c.reference, cl.c.common_name, cl.c.version))))
    today = certs.utc_today()
    rows = [_decorate(dict(r), today) for r in conn.execute(stmt).mappings()]
    if badge:
        rows = [r for r in rows if r["badge"] == badge]
    if expiring_within is not None:
        # Already-expired ACTIVE records are included: an overdue renewal is the most urgent
        # thing on the list, not something to drop because it is past the window's start.
        rows = [r for r in rows if r["lifecycle_status"] == "ACTIVE"
                and r["days_left"] is not None and r["days_left"] <= expiring_within]
    rows.sort(key=_sort_key)
    return rows


# ------------------------------------------------------------------ list / summary / reports
# Declared before /{cert_id} so "summary" and "report.csv" are never taken for an id.

@router.get("")
@_safe("list certificates")
def list_certificates(kind: str | None = Query(None), badge: str | None = Query(None),
                      owner_person_id: str | None = Query(None), asset_id: str | None = Query(None),
                      data_item_id: str | None = Query(None), vendor_id: str | None = Query(None),
                      expiring_within: int | None = Query(None, ge=0, le=3650),
                      q: str | None = Query(None),
                      user: Principal = Depends(require("certificates", "view")),
                      conn=Depends(get_conn)):
    if kind and kind not in certs.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(certs.KINDS)}")
    if badge and badge not in certs.BADGES:
        raise HTTPException(400, f"badge must be one of {', '.join(certs.BADGES)}")
    return _query_rows(conn, user.tenant_id, kind=kind, badge=badge,
                       owner_person_id=owner_person_id, asset_id=asset_id,
                       data_item_id=data_item_id, vendor_id=vendor_id,
                       expiring_within=expiring_within, q=(q or "").strip() or None)


@router.get("/summary")
@_safe("certificate summary")
def summary(kind: str | None = Query(None),
            user: Principal = Depends(require("certificates", "view")), conn=Depends(get_conn)):
    if kind and kind not in certs.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(certs.KINDS)}")
    cl = t("certificates_licenses")
    stmt = select(cl.c.lifecycle_status, cl.c.expiry_date).where(cl.c.tenant_id == user.tenant_id)
    if kind:
        stmt = stmt.where(cl.c.kind == kind)
    today = certs.utc_today()
    out = {b: 0 for b in certs.BADGES}
    total = 0
    for r in conn.execute(stmt).mappings():
        out[certs.badge(r["lifecycle_status"], r["expiry_date"], today)] += 1
        total += 1
    out["total"] = total
    return out


REPORT_COLUMNS = ["name", "type", "issuer_vendor", "vendor", "version", "reference",
                  "common_name", "start_date", "expiry_date", "days_left", "status",
                  "lifecycle_status", "renewal_owner", "linked_assets", "linked_data_items",
                  "auto_renew", "seats", "cost", "currency"]


def _report_rows(conn, tenant_id: str, window: str, kind: str | None) -> list[dict]:
    if window not in REPORT_WINDOWS:
        raise HTTPException(400, "window must be 30, 60, 90 or all")
    if kind and kind not in certs.KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(certs.KINDS)}")
    rows = _query_rows(conn, tenant_id, kind=kind, expiring_within=REPORT_WINDOWS[window])
    ids = [r["id"] for r in rows]
    assets: dict[str, list[str]] = {}
    data: dict[str, list[str]] = {}
    if ids:
        ca, a = t("certificate_assets"), t("assets")
        for r in conn.execute(select(ca.c.certificate_id, a.c.name)
                              .join(a, and_(a.c.id == ca.c.asset_id, a.c.tenant_id == ca.c.tenant_id))
                              .where(ca.c.tenant_id == tenant_id, ca.c.certificate_id.in_(ids))
                              .order_by(a.c.name)).mappings():
            assets.setdefault(r["certificate_id"], []).append(r["name"])
        cd, di = t("certificate_data_items"), t("data_items")
        for r in conn.execute(select(cd.c.certificate_id, di.c.name)
                              .join(di, and_(di.c.id == cd.c.data_item_id,
                                             di.c.tenant_id == cd.c.tenant_id))
                              .where(cd.c.tenant_id == tenant_id, cd.c.certificate_id.in_(ids))
                              .order_by(di.c.name)).mappings():
            data.setdefault(r["certificate_id"], []).append(r["name"])
    return [{
        "name": r["name"], "type": KIND_LABEL[r["kind"]], "issuer_vendor": r["issuer_vendor"] or "",
        "vendor": r["vendor_name"] or "", "version": r["version"] or "",
        "reference": r["reference"] or "", "common_name": r["common_name"] or "",
        "start_date": (r["start_date"] or "")[:10], "expiry_date": (r["expiry_date"] or "")[:10],
        "days_left": "" if r["days_left"] is None else str(r["days_left"]),
        "status": BADGE_LABEL[r["badge"]], "lifecycle_status": r["lifecycle_status"],
        "renewal_owner": r["renewal_owner_name"] or "",
        "linked_assets": "; ".join(assets.get(r["id"], [])),
        "linked_data_items": "; ".join(data.get(r["id"], [])),
        "auto_renew": "yes" if r["auto_renew"] else "no",
        "seats": "" if r["seats"] is None else str(r["seats"]),
        "cost": "" if r["cost_amount"] is None else str(r["cost_amount"]),
        "currency": r["cost_currency"] or "",
    } for r in rows]


def _csv_cell(v: str) -> str:
    # A cell starting with one of these is run as a formula by Excel (CSV injection).
    return "'" + v if v and v[0] in "=+-@\t\r" else v


def _report_name(window: str, ext: str) -> str:
    span = "all" if window == "all" else f"{window}d"
    return f"certificate-expiry-{span}-{certs.utc_today().isoformat()}.{ext}"


@router.get("/report.csv")
@_safe("certificate report csv")
def report_csv(window: str = Query("all"), kind: str | None = Query(None),
               user: Principal = Depends(require("certificates", "view")), conn=Depends(get_conn)):
    rows = _report_rows(conn, user.tenant_id, window, kind)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(REPORT_COLUMNS)
    for r in rows:
        w.writerow([_csv_cell(r[c]) for c in REPORT_COLUMNS])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.report_exported", entity_type="certificate",
                 detail={"format": "csv", "window": window, "kind": kind, "rows": len(rows)})
    # utf-8-sig: a BOM so Excel reads non-ASCII names correctly. Still UTF-8.
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(_report_name(window, "csv"))})


def _md(v: str) -> str:
    return (v or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ") or "—"


@router.get("/report.pdf")
@_safe("certificate report pdf")
def report_pdf(window: str = Query("all"), kind: str | None = Query(None),
               user: Principal = Depends(require("certificates", "view")), conn=Depends(get_conn)):
    from api.rendering import branding, render
    rows = _report_rows(conn, user.tenant_id, window, kind)
    today = certs.utc_today().isoformat()
    scope = ("every record" if window == "all"
             else f"active records expiring within {window} days, or already expired")
    kind_note = f" Type: {KIND_LABEL[kind]}." if kind else ""
    parts = [f"Generated {today}. Scope: {scope}.{kind_note} {len(rows)} record(s).", ""]
    if not rows:
        parts.append("Nothing in scope.")
    else:
        parts += ["| Name | Type | Issuer / vendor | Version | Expiry | Days left | Status | "
                  "Renewal owner | Linked to |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for r in rows:
            linked = "; ".join(x for x in (r["linked_assets"], r["linked_data_items"]) if x)
            parts.append(
                f"| {_md(r['name'])} | {_md(r['type'])} | {_md(r['issuer_vendor'] or r['vendor'])} | "
                f"{_md(r['version'])} | {_md(r['expiry_date'])} | {_md(r['days_left'])} | "
                f"{_md(r['status'])} | {_md(r['renewal_owner'])} | {_md(linked)} |")
    lh = branding.letterhead(conn, user.tenant_id)
    pdf, _engine = render.render_pdf(
        title="Certificate & licence expiry report", body_md="\n".join(parts),
        classification="INTERNAL", version_label=today, status="REPORT",
        org=lh["org"], logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"],
        logo_h=lh["height"])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.report_exported", entity_type="certificate",
                 detail={"format": "pdf", "window": window, "kind": kind, "rows": len(rows)})
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(_report_name(window, "pdf"))})


# ------------------------------------------------------------------ CRUD

@router.post("", status_code=201)
@_safe("create certificate")
def create_certificate(body: CertificateIn,
                       user: Principal = Depends(require("certificates", "add"))):
    raw = body.model_dump()
    asset_ids, data_item_ids = raw.pop("asset_ids"), raw.pop("data_item_ids")
    vals = _norm(raw)
    _validate(vals, vals)
    cid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        _check_refs(conn, user.tenant_id, vals)
        conn.execute(insert(t("certificates_licenses")).values(
            id=cid, tenant_id=user.tenant_id, created_by_user_id=user.user_id,
            created_at=now, updated_at=now, **vals))
        _link_assets(conn, user.tenant_id, cid, asset_ids)
        _link_data_items(conn, user.tenant_id, cid, data_item_ids)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.created", entity_type="certificate", entity_id=cid,
                 detail={"name": vals["name"], "kind": vals["kind"],
                         "expiry_date": vals.get("expiry_date")})
    return {"id": cid}


@router.get("/{cert_id}")
@_safe("certificate detail")
def certificate_detail(cert_id: str, user: Principal = Depends(require("certificates", "view")),
                       conn=Depends(get_conn)):
    tid = user.tenant_id
    cl = t("certificates_licenses")
    row = conn.execute(_list_stmt(tid).where(cl.c.id == cert_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "certificate or licence not found")
    today = certs.utc_today()
    out = _decorate(dict(row), today)

    ca, a = t("certificate_assets"), t("assets")
    out["assets"] = [dict(r) for r in conn.execute(
        select(a.c.id, a.c.name, a.c.asset_type, a.c.criticality, a.c.hostname)
        .join(ca, and_(ca.c.asset_id == a.c.id, ca.c.tenant_id == a.c.tenant_id))
        .where(ca.c.certificate_id == cert_id, ca.c.tenant_id == tid).order_by(a.c.name)).mappings()]
    cd, di = t("certificate_data_items"), t("data_items")
    out["data_items"] = [dict(r) for r in conn.execute(
        select(di.c.id, di.c.name, di.c.classification)
        .join(cd, and_(cd.c.data_item_id == di.c.id, cd.c.tenant_id == di.c.tenant_id))
        .where(cd.c.certificate_id == cert_id, cd.c.tenant_id == tid).order_by(di.c.name)).mappings()]

    def brief(r):
        return {"id": r["id"], "name": r["name"], "version": r["version"],
                "expiry_date": r["expiry_date"], "lifecycle_status": r["lifecycle_status"],
                "badge": certs.badge(r["lifecycle_status"], r["expiry_date"], today)}

    fields = (cl.c.id, cl.c.name, cl.c.version, cl.c.expiry_date, cl.c.lifecycle_status)
    succ = conn.execute(select(*fields).where(
        cl.c.id == out["renewed_by_id"], cl.c.tenant_id == tid)).mappings().first() \
        if out["renewed_by_id"] else None
    out["renewed_by"] = brief(succ) if succ else None
    out["renews"] = [brief(r) for r in conn.execute(select(*fields).where(
        cl.c.renewed_by_id == cert_id, cl.c.tenant_id == tid).order_by(cl.c.expiry_date)).mappings()]

    m = t("certificate_expiry_marks")
    out["alerts"] = [dict(r) for r in conn.execute(
        select(m.c.expiry_date, m.c.threshold_days, m.c.notified_at)
        .where(m.c.certificate_id == cert_id, m.c.tenant_id == tid)
        .order_by(m.c.notified_at.desc(), m.c.threshold_days)).mappings()]

    out["file"] = None
    if out["file_id"]:
        f = t("files")
        fr = conn.execute(select(f.c.id, f.c.original_name, f.c.mime_type, f.c.size_bytes,
                                 f.c.sha256, f.c.created_at)
                          .where(f.c.id == out["file_id"], f.c.tenant_id == tid)).mappings().first()
        out["file"] = dict(fr) if fr else None
    return out


@router.patch("/{cert_id}")
@_safe("update certificate")
def update_certificate(cert_id: str, body: CertificatePatch,
                       user: Principal = Depends(require("certificates", "edit"))):
    vals = _norm(body.model_dump(exclude_unset=True))
    if not vals:
        raise HTTPException(400, "nothing to update")
    with engine.begin() as conn:
        cur = _get(conn, user.tenant_id, cert_id, lock=True)
        if "lifecycle_status" in vals and cur["lifecycle_status"] == "RENEWED":
            raise HTTPException(409, "this record has been renewed; its status follows its "
                                     "successor")
        _validate(vals, {**cur, **vals})
        _check_refs(conn, user.tenant_id, vals)
        conn.execute(update(t("certificates_licenses"))
                     .where(t("certificates_licenses").c.id == cert_id,
                            t("certificates_licenses").c.tenant_id == user.tenant_id)
                     .values(**vals, updated_at=now_iso()))
    changed = sorted(k for k in vals if vals[k] != cur.get(k))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.updated", entity_type="certificate", entity_id=cert_id,
                 detail={"fields": changed,
                         **({"expiry_date": vals["expiry_date"]} if "expiry_date" in changed else {})})
    return {"ok": True}


@router.delete("/{cert_id}")
@_safe("delete certificate")
def delete_certificate(cert_id: str, user: Principal = Depends(require("certificates", "delete"))):
    cl, files_t = t("certificates_licenses"), t("files")
    key = None
    with engine.begin() as conn:
        cur = _get(conn, user.tenant_id, cert_id, lock=True)
        # The FK would null the predecessor's renewed_by_id, which its RENEWED status forbids.
        # Without its successor the old record is simply the live one again.
        conn.execute(update(cl).where(cl.c.renewed_by_id == cert_id,
                                      cl.c.tenant_id == user.tenant_id)
                     .values(lifecycle_status="ACTIVE", renewed_by_id=None, updated_at=now_iso()))
        if cur["file_id"]:
            key = conn.execute(select(files_t.c.storage_key).where(
                files_t.c.id == cur["file_id"], files_t.c.tenant_id == user.tenant_id)).scalar()
        conn.execute(delete(cl).where(cl.c.id == cert_id, cl.c.tenant_id == user.tenant_id))
        if cur["file_id"]:      # after the record: files.id is RESTRICT-referenced
            conn.execute(delete(files_t).where(files_t.c.id == cur["file_id"],
                                               files_t.c.tenant_id == user.tenant_id))
    if key:                     # only once the row is gone, same order as evidence.py
        storage.delete(key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.deleted", entity_type="certificate", entity_id=cert_id,
                 detail={"name": cur["name"], "kind": cur["kind"]})
    return {"ok": True}


# ------------------------------------------------------------------ renewal

_COPIED_ON_RENEW = ("name", "kind", "issuer_vendor", "vendor_third_party_id", "version",
                    "reference", "common_name", "subject_alt_names", "seats", "start_date",
                    "expiry_date", "renewal_owner_person_id", "auto_renew", "cost_amount",
                    "cost_currency", "notes")


@router.post("/{cert_id}/renew", status_code=201)
@_safe("renew certificate")
def renew_certificate(cert_id: str, body: RenewIn,
                      user: Principal = Depends(require("certificates", "edit"))):
    """Create the successor, pre-filled from this record plus the caller's overrides, with the
    same asset and data links; mark this one RENEWED → successor. The attachment and the alert
    marks stay with the old record: they describe the old certificate."""
    overrides = _norm(body.model_dump(exclude_unset=True))
    tid = user.tenant_id
    cl, ca, cd = t("certificates_licenses"), t("certificate_assets"), t("certificate_data_items")
    new_id, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        old = _get(conn, tid, cert_id, lock=True)
        if old["lifecycle_status"] != "ACTIVE":
            raise HTTPException(409, f"only an active record can be renewed (this one is "
                                     f"{old['lifecycle_status'].lower()})")
        vals = {k: old[k] for k in _COPIED_ON_RENEW}
        vals.update(overrides)
        _validate(overrides, vals)
        if not vals.get("name"):
            raise HTTPException(400, "name cannot be empty")
        _check_refs(conn, tid, overrides)
        conn.execute(insert(cl).values(id=new_id, tenant_id=tid, lifecycle_status="ACTIVE",
                                       created_by_user_id=user.user_id, created_at=now,
                                       updated_at=now, **vals))
        asset_ids = list(conn.execute(select(ca.c.asset_id).where(
            ca.c.certificate_id == cert_id, ca.c.tenant_id == tid)).scalars())
        item_ids = list(conn.execute(select(cd.c.data_item_id).where(
            cd.c.certificate_id == cert_id, cd.c.tenant_id == tid)).scalars())
        _link_assets(conn, tid, new_id, asset_ids)
        _link_data_items(conn, tid, new_id, item_ids)
        conn.execute(update(cl).where(cl.c.id == cert_id, cl.c.tenant_id == tid).values(
            lifecycle_status="RENEWED", renewed_by_id=new_id, updated_at=now))
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="certificate.renewed",
                 entity_type="certificate", entity_id=cert_id,
                 detail={"successor_id": new_id, "old_expiry_date": old["expiry_date"],
                         "new_expiry_date": vals.get("expiry_date")})
    return {"id": new_id, "renewed_id": cert_id}


# ------------------------------------------------------------------ links

@router.post("/{cert_id}/assets/{asset_id}", status_code=201)
@_safe("link certificate asset")
def link_asset(cert_id: str, asset_id: str,
               user: Principal = Depends(require("certificates", "edit"))):
    with engine.begin() as conn:
        _get(conn, user.tenant_id, cert_id)
        _link_assets(conn, user.tenant_id, cert_id, [asset_id])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.asset_linked", entity_type="certificate", entity_id=cert_id,
                 detail={"asset_id": asset_id})
    return {"ok": True}


@router.delete("/{cert_id}/assets/{asset_id}")
@_safe("unlink certificate asset")
def unlink_asset(cert_id: str, asset_id: str,
                 user: Principal = Depends(require("certificates", "edit"))):
    ca = t("certificate_assets")
    with engine.begin() as conn:
        _get(conn, user.tenant_id, cert_id)
        res = conn.execute(delete(ca).where(ca.c.certificate_id == cert_id,
                                            ca.c.asset_id == asset_id,
                                            ca.c.tenant_id == user.tenant_id))
        if not res.rowcount:
            raise HTTPException(404, "that asset is not linked")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.asset_unlinked", entity_type="certificate", entity_id=cert_id,
                 detail={"asset_id": asset_id})
    return {"ok": True}


@router.post("/{cert_id}/data-items/{data_item_id}", status_code=201)
@_safe("link certificate data item")
def link_data_item(cert_id: str, data_item_id: str,
                   user: Principal = Depends(require("certificates", "edit"))):
    with engine.begin() as conn:
        _get(conn, user.tenant_id, cert_id)
        _link_data_items(conn, user.tenant_id, cert_id, [data_item_id])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.data_item_linked", entity_type="certificate",
                 entity_id=cert_id, detail={"data_item_id": data_item_id})
    return {"ok": True}


@router.delete("/{cert_id}/data-items/{data_item_id}")
@_safe("unlink certificate data item")
def unlink_data_item(cert_id: str, data_item_id: str,
                     user: Principal = Depends(require("certificates", "edit"))):
    cd = t("certificate_data_items")
    with engine.begin() as conn:
        _get(conn, user.tenant_id, cert_id)
        res = conn.execute(delete(cd).where(cd.c.certificate_id == cert_id,
                                            cd.c.data_item_id == data_item_id,
                                            cd.c.tenant_id == user.tenant_id))
        if not res.rowcount:
            raise HTTPException(404, "that data item is not linked")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.data_item_unlinked", entity_type="certificate",
                 entity_id=cert_id, detail={"data_item_id": data_item_id})
    return {"ok": True}


# ------------------------------------------------------------------ attachment
# Into `files`, not the evidence vault — the same reasoning as third_party_agreements.file_id:
# the PDF of a licence agreement is an attribute of this record, with this record's expiry.

@router.post("/{cert_id}/file", status_code=201)
@_safe("upload certificate file")
async def upload_file(cert_id: str, file: UploadFile = File(...),
                      user: Principal = Depends(require("certificates", "edit"))):
    data = await file.read()
    if len(data) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, f"file exceeds {settings.max_upload_mb} MB limit")
    cl, files_t, members = t("certificates_licenses"), t("files"), t("tenant_members")
    with engine.connect() as conn:      # 404 before writing anything to the vault
        row = conn.execute(select(cl.c.id, cl.c.file_id).where(
            cl.c.id == cert_id, cl.c.tenant_id == user.tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "certificate or licence not found")

    name = file.filename or "attachment"
    key, sha, size = storage.save(user.tenant_id, data, name)
    file_id, now = str(uuid.uuid4()), now_iso()
    old_key = None
    try:
        with engine.begin() as conn:
            member_id = conn.execute(select(members.c.id).where(
                members.c.tenant_id == user.tenant_id,
                members.c.user_id == user.user_id)).scalar() if user.user_id else None
            current = conn.execute(select(cl.c.file_id).where(
                cl.c.id == cert_id, cl.c.tenant_id == user.tenant_id).with_for_update()).scalar()
            if current:                 # replacing: remember the old blob to sweep after commit
                old_key = conn.execute(select(files_t.c.storage_key).where(
                    files_t.c.id == current)).scalar()
            conn.execute(insert(files_t).values(
                id=file_id, tenant_id=user.tenant_id, storage_key=key, original_name=name,
                mime_type=file.content_type, size_bytes=size, sha256=sha,
                uploaded_by_member_id=member_id, created_at=now))
            conn.execute(update(cl).where(cl.c.id == cert_id, cl.c.tenant_id == user.tenant_id)
                         .values(file_id=file_id, updated_at=now))
            if current:
                conn.execute(delete(files_t).where(files_t.c.id == current))
    except Exception:
        storage.delete(key)             # nothing references the new blob; do not orphan it
        raise
    if old_key:
        storage.delete(old_key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.file_uploaded", entity_type="certificate", entity_id=cert_id,
                 detail={"sha256": sha, "name": name})
    return {"file_id": file_id, "original_name": name, "size_bytes": size, "sha256": sha}


@router.get("/{cert_id}/file")
@_safe("download certificate file")
def download_file(cert_id: str,
                  disposition: str = Query("attachment", pattern="^(attachment|inline)$"),
                  user: Principal = Depends(require("certificates", "view")),
                  conn=Depends(get_conn)):
    cl, files_t = t("certificates_licenses"), t("files")
    row = conn.execute(
        select(files_t.c.storage_key, files_t.c.original_name, files_t.c.mime_type)
        .join(cl, and_(cl.c.file_id == files_t.c.id, cl.c.tenant_id == files_t.c.tenant_id))
        .where(cl.c.id == cert_id, cl.c.tenant_id == user.tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "file not found")
    path = storage.path_for(row["storage_key"])
    if not path.exists():
        raise HTTPException(410, "file missing from vault")
    return FileResponse(path, media_type=row["mime_type"] or "application/octet-stream",
                        headers={"Content-Disposition": content_disposition(
                            disposition, row["original_name"] or "attachment")})


@router.delete("/{cert_id}/file")
@_safe("delete certificate file")
def delete_file(cert_id: str, user: Principal = Depends(require("certificates", "edit"))):
    """Gated on `edit`, not `delete`: removing the attachment edits the record."""
    cl, files_t = t("certificates_licenses"), t("files")
    with engine.begin() as conn:
        cur = _get(conn, user.tenant_id, cert_id, lock=True)
        if not cur["file_id"]:
            raise HTTPException(404, "no file on this record")
        key = conn.execute(select(files_t.c.storage_key).where(
            files_t.c.id == cur["file_id"], files_t.c.tenant_id == user.tenant_id)).scalar()
        conn.execute(update(cl).where(cl.c.id == cert_id, cl.c.tenant_id == user.tenant_id)
                     .values(file_id=None, updated_at=now_iso()))
        conn.execute(delete(files_t).where(files_t.c.id == cur["file_id"],
                                           files_t.c.tenant_id == user.tenant_id))
    if key:
        storage.delete(key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="certificate.file_deleted", entity_type="certificate", entity_id=cert_id)
    return {"ok": True}
