"""#66 — risk assessment: methodology, heatmap, analytics, report, and per-risk governance
(treatment actions, periodic reviews, approval workflow, change history).

Two routers:
  • `router` (/risk-assessment/...) holds the organisation-wide aggregates. They are NOT under
    /risks/... because registers.router is mounted first and its GET /risks/{risk_id} would
    capture /risks/heatmap as risk_id="heatmap".
  • `risks_router` (/risks/{id}/...) holds the per-risk routes. Each has a second path segment,
    so the register's one-segment /risks/{risk_id} cannot shadow them.

Bands and colours always come from risk_methodology (the organisation's configuration), never
from util.risk_band, so a band edit re-colours every screen and export at once.
"""

from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import delete, insert, select, update

from api.core import activity
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import IsoDate, StrictModel, add_months, now_iso, today_iso
from api.domain import risk_governance as gov
from api.domain import risk_methodology as meth
from api.domain import vocabularies
from api.rendering import branding, render
from api.rendering.filenames import attachment

router = APIRouter(prefix="/risk-assessment", tags=["risk-assessment"])
risks_router = APIRouter(prefix="/risks", tags=["risk-assessment"])

ACTION_STATUSES = ("PLANNED", "IN_PROGRESS", "DONE", "CANCELLED")
OPEN_ACTION = ("PLANNED", "IN_PROGRESS")
REVIEW_OUTCOMES = ("NO_CHANGE", "RESCORED", "CLOSED", "ESCALATED")
DECISIONS = ("APPROVED", "ACCEPTED", "RETURNED")
SCORE_FIELDS = ("inherent_likelihood", "inherent_impact", "residual_likelihood", "residual_impact")
REVIEW_DUE_WINDOW_DAYS = 30
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


# ------------------------------------------------------------------ helpers

def _server_error(what: str, e: Exception):
    logger.error(f"risk assessment: {what} failed: {e}")
    return HTTPException(500, "something went wrong — try again")


def _risk(conn, tenant_id: str, risk_id: str) -> dict:
    rk = t("risks")
    r = conn.execute(select(rk).where(rk.c.id == risk_id, rk.c.tenant_id == tenant_id)
                     ).mappings().first()
    if r is None:
        raise HTTPException(404, "risk not found")
    return dict(r)


def _person_must_exist(conn, tenant_id: str, person_id: str | None, what: str) -> None:
    if person_id is None:
        return
    ppl = t("people")
    if conn.execute(select(ppl.c.id).where(ppl.c.id == person_id,
                                           ppl.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, f"{what} must be a person in this organisation")


def _row_must_exist(conn, table: str, tenant_id: str, row_id: str | None, what: str) -> None:
    if row_id is None:
        return
    tb = t(table)
    if conn.execute(select(tb.c.id).where(tb.c.id == row_id,
                                          tb.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, f"{what} not found in this organisation")


def _person_names(conn, tenant_id: str, ids) -> dict[str, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    ppl = t("people")
    return {r[0]: r[1] for r in conn.execute(select(ppl.c.id, ppl.c.full_name).where(
        ppl.c.tenant_id == tenant_id, ppl.c.id.in_(ids)))}


def _user_names(conn, ids) -> dict[str, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    u = t("users")
    return {r[0]: r[1] or r[2] for r in conn.execute(
        select(u.c.id, u.c.full_name, u.c.email).where(u.c.id.in_(ids)))}


def _needs_login(user: Principal, what: str) -> str:
    """Approval events name a login (actor_user_id NOT NULL); an unattributed token cannot act."""
    if not user.user_id:
        raise HTTPException(403, f"an API token must act for a login to {what}")
    return user.user_id


def _day(v: str | None) -> str | None:
    return v[:10] if v else None


def _is_overdue(action: dict, today: str) -> bool:
    return (action["status"] in OPEN_ACTION and bool(action.get("due_at"))
            and action["due_at"][:10] < today)


def _current_score(r: dict) -> int | None:
    """The score appetite is judged on: residual once the risk has been treated, else inherent."""
    return r["residual_score"] if r.get("residual_score") is not None else r.get("inherent_score")


def _risks_in_scope(conn, tenant_id: str, *, status: str | None = "OPEN", category=None,
                    owner_person_id=None, approval_status=None) -> list[dict]:
    rk, ppl = t("risks"), t("people")
    stmt = (select(rk, ppl.c.full_name.label("owner_name")).select_from(rk)
            .outerjoin(ppl, (ppl.c.id == rk.c.owner_person_id) & (ppl.c.tenant_id == rk.c.tenant_id))
            .where(rk.c.tenant_id == tenant_id)
            .order_by(rk.c.inherent_score.desc().nullslast(), rk.c.title))
    if status and status != "all":
        stmt = stmt.where(rk.c.status == status)
    if category:
        stmt = stmt.where(rk.c.category == category)
    if owner_person_id:
        stmt = stmt.where(rk.c.owner_person_id == owner_person_id)
    if approval_status:
        stmt = stmt.where(rk.c.approval_status == approval_status)
    bands = meth.bands_for(conn, tenant_id)
    return [meth.decorate(dict(r), bands) for r in conn.execute(stmt).mappings()]


def _check_filters(status: str | None, approval_status: str | None) -> None:
    if status not in (None, "OPEN", "CLOSED", "all"):
        raise HTTPException(400, "status must be OPEN, CLOSED or all")
    if approval_status and approval_status not in gov.APPROVAL_STATUSES:
        raise HTTPException(400, "approval_status must be one of " + ", ".join(gov.APPROVAL_STATUSES))


def _risk_summary(r: dict) -> dict:
    keys = ("id", "reference", "title", "category", "status", "approval_status", "treatment",
            "owner_person_id", "owner_name", "inherent_likelihood", "inherent_impact",
            "inherent_score", "inherent_band", "inherent_band_colour", "residual_likelihood",
            "residual_impact", "residual_score", "residual_band", "residual_band_colour",
            "next_review_at")
    return {k: r.get(k) for k in keys}


# ------------------------------------------------------------------ methodology

class ScaleLevelIn(StrictModel):
    level: int
    label: str
    definition: str | None = None


class BandIn(StrictModel):
    band: str
    min_score: int
    max_score: int
    colour: str


class MethodologyIn(StrictModel):
    likelihood: list[ScaleLevelIn] | None = None
    impact: list[ScaleLevelIn] | None = None
    bands: list[BandIn] | None = None
    appetite_max_score: int | None = None


@router.get("/methodology")
def get_methodology(user: Principal = Depends(require("risks", "view")), conn=Depends(get_conn)):
    return meth.methodology_for(conn, user.tenant_id)


@router.put("/methodology")
def put_methodology(body: MethodologyIn, user: Principal = Depends(require("risks", "approve"))):
    given = body.model_dump(exclude_none=True)
    if not given:
        raise HTTPException(400, "nothing to update")
    problems: list[str] = []
    if body.likelihood is not None:
        problems += meth.validate_scale("LIKELIHOOD", given["likelihood"])
    if body.impact is not None:
        problems += meth.validate_scale("IMPACT", given["impact"])
    if body.bands is not None:
        problems += meth.validate_bands(given["bands"])
    if body.appetite_max_score is not None and not (1 <= body.appetite_max_score <= 25):
        problems.append("appetite_max_score must be between 1 and 25")
    if problems:
        raise HTTPException(400, "; ".join(problems))
    try:
        with engine.begin() as conn:
            before = meth.methodology_for(conn, user.tenant_id)
            meth.save(conn, user.tenant_id, user.user_id, likelihood=given.get("likelihood"),
                      impact=given.get("impact"), bands=given.get("bands"),
                      appetite_max_score=body.appetite_max_score)
            after = meth.methodology_for(conn, user.tenant_id)
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error("saving the methodology", e)
    changes = {k: [before[k], after[k]] for k in ("likelihood", "impact", "bands", "appetite_max_score")
               if before[k] != after[k]}
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="risk.methodology_updated", entity_type="risk_methodology",
                 entity_id=user.tenant_id, detail={"changes": changes})
    return after


# ------------------------------------------------------------------ heatmap

@router.get("/heatmap")
def heatmap(basis: str = Query("inherent"), status: str = Query("OPEN"),
            category: str | None = Query(None), owner_person_id: str | None = Query(None),
            approval_status: str | None = Query(None),
            user: Principal = Depends(require("risks", "view")), conn=Depends(get_conn)):
    if basis not in ("inherent", "residual"):
        raise HTTPException(400, "basis must be inherent or residual")
    _check_filters(status, approval_status)
    m = meth.methodology_for(conn, user.tenant_id)
    risks = _risks_in_scope(conn, user.tenant_id, status=status, category=category,
                            owner_person_id=owner_person_id, approval_status=approval_status)
    by_cell: dict[tuple[int, int], list[str]] = {}
    unscored = 0
    for r in risks:
        l, i = r[f"{basis}_likelihood"], r[f"{basis}_impact"]
        if l is None or i is None:
            unscored += 1
            continue
        by_cell.setdefault((l, i), []).append(r["id"])
    cells = []
    for l in range(meth.MATRIX_SIZE, 0, -1):            # rows top-down: likelihood 5 → 1
        for i in range(1, meth.MATRIX_SIZE + 1):
            b = meth.band_of(l * i, m["bands"])
            ids = by_cell.get((l, i), [])
            cells.append({"likelihood": l, "impact": i, "score": l * i,
                          "band": b["band"] if b else None, "colour": b["colour"] if b else None,
                          "count": len(ids), "risk_ids": ids})
    return {"basis": basis, "matrix_size": meth.MATRIX_SIZE, "bands": m["bands"],
            "appetite_max_score": m["appetite_max_score"],
            "likelihood": m["likelihood"], "impact": m["impact"], "cells": cells,
            "unscored": unscored, "risks": [_risk_summary(r) for r in risks]}


# ------------------------------------------------------------------ analytics

def _open_actions(conn, tenant_id: str) -> list[dict]:
    rta, rk, ppl = t("risk_treatment_actions"), t("risks"), t("people")
    return [dict(r) for r in conn.execute(
        select(rta, rk.c.reference.label("risk_reference"), rk.c.title.label("risk_title"),
               ppl.c.full_name.label("owner_name"))
        .join(rk, (rk.c.id == rta.c.risk_id) & (rk.c.tenant_id == rta.c.tenant_id))
        .outerjoin(ppl, (ppl.c.id == rta.c.owner_person_id) & (ppl.c.tenant_id == rta.c.tenant_id))
        .where(rta.c.tenant_id == tenant_id, rta.c.status.in_(OPEN_ACTION))
        .order_by(rta.c.due_at.asc().nullslast())).mappings()]


def _analytics(conn, tenant_id: str) -> dict:
    today = today_iso()
    horizon = (dt.date.fromisoformat(today) + dt.timedelta(days=REVIEW_DUE_WINDOW_DAYS)).isoformat()
    m = meth.methodology_for(conn, tenant_id)
    appetite = m["appetite_max_score"]
    every = _risks_in_scope(conn, tenant_id, status="all")
    open_ = [r for r in every if r["status"] == "OPEN"]

    def band_counts(basis: str) -> dict:
        out = {b: 0 for b in meth.BANDS}
        out["UNSCORED"] = 0
        for r in open_:
            out[r[f"{basis}_band"] or "UNSCORED"] += 1
        return out

    movement = {ib: {rb: 0 for rb in meth.BANDS} for ib in meth.BANDS}
    for r in open_:
        if r["inherent_band"] and r["residual_band"]:
            movement[r["inherent_band"]][r["residual_band"]] += 1

    by_owner: dict[str | None, dict] = {}
    for r in open_:
        o = by_owner.setdefault(r["owner_person_id"], {
            "owner_person_id": r["owner_person_id"], "owner_name": r["owner_name"],
            "count": 0, "high_or_critical": 0})
        o["count"] += 1
        if (r["residual_band"] or r["inherent_band"]) in ("HIGH", "CRITICAL"):
            o["high_or_critical"] += 1
    by_category: dict[str | None, int] = {}
    for r in open_:
        by_category[r["category"]] = by_category.get(r["category"], 0) + 1

    overdue_actions = [{**a, "is_overdue": True} for a in _open_actions(conn, tenant_id)
                       if _is_overdue(a, today)]
    reviews_overdue = [_risk_summary(r) for r in open_
                       if r["next_review_at"] and r["next_review_at"][:10] < today]
    reviews_due = [_risk_summary(r) for r in open_
                   if r["next_review_at"] and today <= r["next_review_at"][:10] <= horizon]
    above = [{**_risk_summary(r), "current_score": _current_score(r)} for r in open_
             if (_current_score(r) or 0) > appetite and r["approval_status"] != "ACCEPTED"]
    return {
        "generated_at": now_iso(),
        "appetite_max_score": appetite,
        "bands": m["bands"],
        "totals": {
            "risks": len(every), "open": len(open_),
            "critical_high_residual": sum(1 for r in open_ if r["residual_band"] in ("HIGH", "CRITICAL")),
            "above_appetite_not_accepted": len(above),
            "overdue_treatments": len(overdue_actions),
            "reviews_overdue": len(reviews_overdue),
            "reviews_due_30_days": len(reviews_due),
        },
        "by_band": {"inherent": band_counts("inherent"), "residual": band_counts("residual")},
        "by_status": {s: sum(1 for r in every if r["status"] == s) for s in ("OPEN", "CLOSED")},
        "by_approval_status": {s: sum(1 for r in every if r["approval_status"] == s)
                               for s in gov.APPROVAL_STATUSES},
        "by_owner": sorted(by_owner.values(), key=lambda o: (-o["count"], o["owner_name"] or "~")),
        "by_category": [{"category": k, "count": v} for k, v in
                        sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0] or "~"))],
        "movement": movement,
        "overdue_treatments": overdue_actions,
        "reviews_overdue": reviews_overdue,
        "reviews_due_soon": reviews_due,
        "above_appetite": above,
    }


@router.get("/analytics")
def analytics(user: Principal = Depends(require("risks", "view")), conn=Depends(get_conn)):
    """Scope: band, owner and category counts cover OPEN risks (closed ones carry no exposure);
    status and approval counts cover every risk."""
    return _analytics(conn, user.tenant_id)


# ------------------------------------------------------------------ report

def _e(v) -> str:
    return html.escape(str(v)) if v not in (None, "") else "—"


def _band_label(score, band) -> str:
    return f"{score} {band.title()}" if score is not None and band else "—"


def report_html(*, m: dict, a: dict, risks: list[dict], open_counts: dict[str, tuple[int, int]],
                generated_by: str | None) -> str:
    """Plain headings and tables (no thead: the document sanitiser drops it)."""
    p = [f"<p>Risk assessment report. Generated {_e(a['generated_at'][:16].replace('T', ' '))} UTC"
         f"{' by ' + _e(generated_by) if generated_by else ''}.</p>"]
    tot = a["totals"]
    p.append("<h2>Summary</h2><table><tbody>")
    for label, v in (("Risks in the register", tot["risks"]), ("Open risks", tot["open"]),
                     ("Open risks rated High or Critical (residual)", tot["critical_high_residual"]),
                     (f"Above appetite (score over {m['appetite_max_score']}) and not accepted",
                      tot["above_appetite_not_accepted"]),
                     ("Overdue treatment actions", tot["overdue_treatments"]),
                     ("Reviews overdue", tot["reviews_overdue"]),
                     ("Reviews due in the next 30 days", tot["reviews_due_30_days"])):
        p.append(f"<tr><td>{_e(label)}</td><td>{_e(v)}</td></tr>")
    p.append("</tbody></table>")

    p.append("<h2>Methodology</h2><table><tbody><tr><td><b>Band</b></td><td><b>Scores</b></td></tr>")
    for b in m["bands"]:
        p.append(f"<tr><td>{_e(b['band'].title())}</td><td>{b['min_score']}–{b['max_score']}</td></tr>")
    p.append("</tbody></table><table><tbody>"
             "<tr><td><b>Level</b></td><td><b>Likelihood</b></td><td><b>Impact</b></td></tr>")
    for li, im in zip(m["likelihood"], m["impact"]):
        p.append(f"<tr><td>{li['level']}</td><td>{_e(li['label'])}</td><td>{_e(im['label'])}</td></tr>")
    p.append("</tbody></table>")

    p.append("<h2>Open risks by band</h2><table><tbody>"
             "<tr><td><b>Band</b></td><td><b>Inherent</b></td><td><b>Residual</b></td></tr>")
    for b in (*meth.BANDS, "UNSCORED"):
        p.append(f"<tr><td>{_e(b.title())}</td><td>{a['by_band']['inherent'][b]}</td>"
                 f"<td>{a['by_band']['residual'][b]}</td></tr>")
    p.append("</tbody></table>")

    p.append("<h2>Risk register</h2><table><tbody><tr><td><b>Ref</b></td><td><b>Risk</b></td>"
             "<td><b>Owner</b></td><td><b>Inherent</b></td><td><b>Residual</b></td>"
             "<td><b>Treatment</b></td><td><b>Status</b></td><td><b>Approval</b></td>"
             "<td><b>Open actions</b></td><td><b>Next review</b></td></tr>")
    for r in risks:
        o, od = open_counts.get(r["id"], (0, 0))
        p.append(
            f"<tr><td>{_e(r['reference'])}</td><td>{_e(r['title'])}</td><td>{_e(r['owner_name'])}</td>"
            f"<td>{_e(_band_label(r['inherent_score'], r['inherent_band']))}</td>"
            f"<td>{_e(_band_label(r['residual_score'], r['residual_band']))}</td>"
            f"<td>{_e((r['treatment'] or '').title())}</td><td>{_e(r['status'].title())}</td>"
            f"<td>{_e(r['approval_status'].title())}</td>"
            f"<td>{o}{f' ({od} overdue)' if od else ''}</td><td>{_e(_day(r['next_review_at']))}</td></tr>")
    p.append("</tbody></table>")

    p.append("<h2>Overdue treatment actions</h2>")
    if a["overdue_treatments"]:
        p.append("<table><tbody><tr><td><b>Risk</b></td><td><b>Action</b></td><td><b>Owner</b></td>"
                 "<td><b>Due</b></td></tr>")
        for x in a["overdue_treatments"]:
            p.append(f"<tr><td>{_e(x['risk_reference'] or x['risk_title'])}</td><td>{_e(x['title'])}</td>"
                     f"<td>{_e(x['owner_name'])}</td><td>{_e(_day(x['due_at']))}</td></tr>")
        p.append("</tbody></table>")
    else:
        p.append("<p>None.</p>")
    return "".join(p)


def _open_counts(conn, tenant_id: str) -> dict[str, tuple[int, int]]:
    today = today_iso()
    out: dict[str, list[int]] = {}
    for a in _open_actions(conn, tenant_id):
        c = out.setdefault(a["risk_id"], [0, 0])
        c[0] += 1
        if _is_overdue(a, today):
            c[1] += 1
    return {k: (v[0], v[1]) for k, v in out.items()}


@router.get("/report.pdf")
def report_pdf(user: Principal = Depends(require("risks", "view")), conn=Depends(get_conn)):
    try:
        m = meth.methodology_for(conn, user.tenant_id)
        a = _analytics(conn, user.tenant_id)
        risks = _risks_in_scope(conn, user.tenant_id, status="all")
        who = _user_names(conn, [user.user_id]).get(user.user_id) if user.user_id else None
        body = report_html(m=m, a=a, risks=risks, open_counts=_open_counts(conn, user.tenant_id),
                           generated_by=who)
        brand = branding.letterhead(conn, user.tenant_id)
        pdf, _engine = render.render_pdf(
            title="Risk assessment report", body_md=body, classification="CONFIDENTIAL",
            version_label=a["generated_at"][:10], status="GENERATED", content_format="HTML",
            org=brand["org"], logo_data_uri=brand["logo_data_uri"],
            logo_w=brand["width"], logo_h=brand["height"])
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error("the PDF report", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="risk.report_exported",
                 entity_type="risk_methodology", entity_id=user.tenant_id,
                 detail={"format": "pdf", "risk_count": len(risks)})
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": attachment(f"risk-assessment-{a['generated_at'][:10]}.pdf")})


CSV_COLUMNS = ["reference", "title", "category", "owner", "inherent_likelihood", "inherent_impact",
               "inherent_score", "inherent_band", "residual_likelihood", "residual_impact",
               "residual_score", "residual_band", "treatment", "status", "approval_status",
               "approved_at", "open_actions", "overdue_actions", "last_reviewed_at",
               "next_review_at", "review_frequency_months"]


def _cell(v) -> str:
    if v is None:
        return ""
    s = str(v)
    return "'" + s if s.startswith(_FORMULA_PREFIXES) else s


@router.get("/report.csv")
def report_csv(user: Principal = Depends(require("risks", "view")), conn=Depends(get_conn)):
    try:
        risks = _risks_in_scope(conn, user.tenant_id, status="all")
        counts = _open_counts(conn, user.tenant_id)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(CSV_COLUMNS)
        for r in risks:
            o, od = counts.get(r["id"], (0, 0))
            row = {**r, "owner": r["owner_name"], "open_actions": o, "overdue_actions": od}
            w.writerow([_cell(row.get(c)) for c in CSV_COLUMNS])
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error("the CSV report", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="risk.report_exported",
                 entity_type="risk_methodology", entity_id=user.tenant_id,
                 detail={"format": "csv", "risk_count": len(risks)})
    # utf-8-sig: a BOM so Excel reads non-ASCII names correctly. Still UTF-8.
    return Response(buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(f"risk-register-{today_iso()}.csv")})


# ------------------------------------------------------------------ treatment actions

class ActionIn(StrictModel):
    title: str
    description: str | None = None
    owner_person_id: str | None = None
    due_at: IsoDate = None
    status: str = "PLANNED"
    completion_note: str | None = None
    evidence_id: str | None = None
    task_id: str | None = None


class ActionPatch(StrictModel):
    title: str | None = None
    description: str | None = None
    owner_person_id: str | None = None
    due_at: IsoDate = None
    status: str | None = None
    completion_note: str | None = None
    evidence_id: str | None = None
    task_id: str | None = None


def _norm(vals: dict) -> dict:
    return {k: (v.strip() or None) if isinstance(v, str) else v for k, v in vals.items()}


def _validate_action(conn, tenant_id: str, vals: dict) -> None:
    if "title" in vals and not vals["title"]:
        raise HTTPException(400, "title cannot be empty")
    if "status" in vals and vals["status"] not in ACTION_STATUSES:
        raise HTTPException(400, "status must be one of " + ", ".join(ACTION_STATUSES))
    if "owner_person_id" in vals:
        _person_must_exist(conn, tenant_id, vals["owner_person_id"], "owner")
    if "evidence_id" in vals:
        _row_must_exist(conn, "evidence", tenant_id, vals["evidence_id"], "evidence")
    if "task_id" in vals:
        _row_must_exist(conn, "tasks", tenant_id, vals["task_id"], "task")


def _actions(conn, tenant_id: str, risk_id: str) -> list[dict]:
    rta, ppl = t("risk_treatment_actions"), t("people")
    today = today_iso()
    rows = [dict(r) for r in conn.execute(
        select(rta, ppl.c.full_name.label("owner_name"))
        .outerjoin(ppl, (ppl.c.id == rta.c.owner_person_id) & (ppl.c.tenant_id == rta.c.tenant_id))
        .where(rta.c.tenant_id == tenant_id, rta.c.risk_id == risk_id)
        .order_by(rta.c.due_at.asc().nullslast(), rta.c.created_at)).mappings()]
    for r in rows:
        r["is_overdue"] = _is_overdue(r, today)
    return rows


def _action(conn, tenant_id: str, risk_id: str, action_id: str) -> dict:
    rta = t("risk_treatment_actions")
    r = conn.execute(select(rta).where(rta.c.id == action_id, rta.c.risk_id == risk_id,
                                       rta.c.tenant_id == tenant_id)).mappings().first()
    if r is None:
        raise HTTPException(404, "treatment action not found")
    return dict(r)


@risks_router.get("/{risk_id}/treatment-actions")
def list_actions(risk_id: str, user: Principal = Depends(require("risks", "view")),
                 conn=Depends(get_conn)):
    _risk(conn, user.tenant_id, risk_id)
    return _actions(conn, user.tenant_id, risk_id)


@risks_router.post("/{risk_id}/treatment-actions", status_code=201)
def create_action(risk_id: str, body: ActionIn, user: Principal = Depends(require("risks", "edit"))):
    vals = _norm(body.model_dump())
    try:
        with engine.begin() as conn:
            _risk(conn, user.tenant_id, risk_id)
            _validate_action(conn, user.tenant_id, vals)
            now = now_iso()
            if vals["status"] == "DONE":
                vals["completed_at"] = now
            aid = str(uuid.uuid4())
            conn.execute(insert(t("risk_treatment_actions")).values(
                id=aid, tenant_id=user.tenant_id, risk_id=risk_id, created_by_user_id=user.user_id,
                created_at=now, updated_at=now, **vals))
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error(f"creating a treatment action on {risk_id}", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="risk.treatment_action.created", entity_type="risk", entity_id=risk_id,
                 detail={"action_id": aid, "title": vals["title"], "status": vals["status"],
                         "due_at": vals["due_at"], "owner_person_id": vals["owner_person_id"]})
    return {"id": aid}


@risks_router.patch("/{risk_id}/treatment-actions/{action_id}")
def update_action(risk_id: str, action_id: str, body: ActionPatch,
                  user: Principal = Depends(require("risks", "edit"))):
    vals = _norm(body.model_dump(exclude_unset=True))
    if not vals:
        raise HTTPException(400, "nothing to update")
    if "status" in vals and vals["status"] is None:
        raise HTTPException(400, "status cannot be empty")
    try:
        with engine.begin() as conn:
            _risk(conn, user.tenant_id, risk_id)
            old = _action(conn, user.tenant_id, risk_id, action_id)
            _validate_action(conn, user.tenant_id, vals)
            changes = gov.diff(old, vals)
            if "status" in changes:
                vals["completed_at"] = now_iso() if vals["status"] == "DONE" else None
            if "due_at" in changes:
                vals["overdue_notified_at"] = None      # a new due date re-arms the reminder
            vals["updated_at"] = now_iso()
            rta = t("risk_treatment_actions")
            conn.execute(update(rta).where(rta.c.id == action_id,
                                           rta.c.tenant_id == user.tenant_id).values(**vals))
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error(f"updating treatment action {action_id}", e)
    if changes:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="risk.treatment_action.updated", entity_type="risk", entity_id=risk_id,
                     detail={"action_id": action_id, "title": old["title"], "changes": changes})
    return {"ok": True}


@risks_router.delete("/{risk_id}/treatment-actions/{action_id}")
def delete_action(risk_id: str, action_id: str,
                  user: Principal = Depends(require("risks", "delete"))):
    try:
        with engine.begin() as conn:
            _risk(conn, user.tenant_id, risk_id)
            old = _action(conn, user.tenant_id, risk_id, action_id)
            rta = t("risk_treatment_actions")
            conn.execute(delete(rta).where(rta.c.id == action_id, rta.c.tenant_id == user.tenant_id))
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error(f"deleting treatment action {action_id}", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="risk.treatment_action.deleted", entity_type="risk", entity_id=risk_id,
                 detail={"action_id": action_id, "title": old["title"]})
    return {"ok": True}


# ------------------------------------------------------------------ reviews

class ReviewIn(StrictModel):
    reviewed_at: IsoDate = None
    outcome: str | None = None
    notes: str | None = None
    reviewer_person_id: str | None = None
    inherent_likelihood: int | None = None
    inherent_impact: int | None = None
    residual_likelihood: int | None = None
    residual_impact: int | None = None
    treatment: str | None = None
    next_review_at: IsoDate = None
    review_frequency_months: int | None = None


def _scores(r: dict) -> dict:
    return {k: r.get(k) for k in (*SCORE_FIELDS, "inherent_score", "inherent_band",
                                  "residual_score", "residual_band", "treatment", "status")}


@risks_router.get("/{risk_id}/reviews")
def list_reviews(risk_id: str, user: Principal = Depends(require("risks", "view")),
                 conn=Depends(get_conn)):
    _risk(conn, user.tenant_id, risk_id)
    rr = t("risk_reviews")
    rows = [dict(r) for r in conn.execute(
        select(rr).where(rr.c.tenant_id == user.tenant_id, rr.c.risk_id == risk_id)
        .order_by(rr.c.reviewed_at.desc(), rr.c.seq.desc())).mappings()]
    people = _person_names(conn, user.tenant_id, (r["reviewer_person_id"] for r in rows))
    users = _user_names(conn, (r["reviewer_user_id"] for r in rows))
    for r in rows:
        r["reviewer_name"] = people.get(r["reviewer_person_id"]) or users.get(r["reviewer_user_id"])
    return rows


@risks_router.post("/{risk_id}/reviews", status_code=201)
def record_review(risk_id: str, body: ReviewIn, user: Principal = Depends(require("risks", "edit"))):
    supplied = body.model_fields_set
    vals = _norm(body.model_dump())
    for f in SCORE_FIELDS:
        v = vals.get(f)
        if v is not None and not (1 <= v <= 5):
            raise HTTPException(400, f"{f} must be between 1 and 5")
    if vals["treatment"] and vals["treatment"] not in vocabularies.TREATMENTS:
        raise HTTPException(400, "treatment must be one of " + ", ".join(vocabularies.TREATMENTS))
    if vals["outcome"] and vals["outcome"] not in REVIEW_OUTCOMES:
        raise HTTPException(400, "outcome must be one of " + ", ".join(REVIEW_OUTCOMES))
    freq = vals["review_frequency_months"]
    if freq is not None and not (1 <= freq <= 120):
        raise HTTPException(400, "review_frequency_months must be between 1 and 120")
    reviewed_at = vals["reviewed_at"] or now_iso()
    if reviewed_at[:10] > today_iso():
        raise HTTPException(400, "a review cannot be dated in the future")
    try:
        with engine.begin() as conn:
            old = _risk(conn, user.tenant_id, risk_id)
            _person_must_exist(conn, user.tenant_id, vals["reviewer_person_id"], "reviewer")
            reviewer = vals["reviewer_person_id"]
            if reviewer is None and user.user_id:
                ppl = t("people")
                reviewer = conn.execute(select(ppl.c.id).where(
                    ppl.c.tenant_id == user.tenant_id, ppl.c.user_id == user.user_id)).scalar()

            new: dict = {f: vals[f] for f in (*SCORE_FIELDS, "treatment")
                         if f in supplied and vals[f] is not None}
            rescored = bool(gov.diff(old, new))
            outcome = vals["outcome"] or ("RESCORED" if rescored else "NO_CHANGE")
            if outcome == "CLOSED":
                new["status"] = "CLOSED"
            if freq is not None:
                new["review_frequency_months"] = freq
            frequency = freq if freq is not None else old["review_frequency_months"]
            if vals["next_review_at"]:
                next_review = vals["next_review_at"]
            elif frequency and outcome != "CLOSED":
                next_review = add_months(reviewed_at[:10], frequency)
            else:
                # Without a schedule, the date that made this review due must not linger and
                # keep the risk "overdue" after it has been reviewed.
                next_review = None
            new["next_review_at"] = next_review
            new["last_reviewed_at"] = reviewed_at
            if reviewer:
                new["reviewed_by_person_id"] = reviewer
            changes = gov.diff(old, new)
            rk = t("risks")
            conn.execute(update(rk).where(rk.c.id == risk_id, rk.c.tenant_id == user.tenant_id)
                         .values(**new, updated_at=now_iso()))
            reset = gov.reset_if_material(conn, tenant_id=user.tenant_id, risk=old,
                                          changes=changes, actor_user_id=user.user_id)

            bands = meth.bands_for(conn, user.tenant_id)
            after = meth.decorate(_risk(conn, user.tenant_id, risk_id), bands)
            before = _scores(meth.decorate(dict(old), bands))
            snapshot = [{"id": a["id"], "title": a["title"], "status": a["status"],
                         "due_at": a["due_at"], "owner_name": a["owner_name"],
                         "completed_at": a["completed_at"], "is_overdue": a["is_overdue"]}
                        for a in _actions(conn, user.tenant_id, risk_id)]
            review_id = str(uuid.uuid4())
            conn.execute(insert(t("risk_reviews")).values(
                id=review_id, tenant_id=user.tenant_id, risk_id=risk_id, reviewed_at=reviewed_at,
                reviewer_person_id=reviewer, reviewer_user_id=user.user_id,
                **{k: after[k] for k in (*SCORE_FIELDS, "inherent_score", "inherent_band",
                                          "residual_score", "residual_band", "treatment",
                                          "status", "approval_status")},
                outcome=outcome, notes=vals["notes"], next_review_at=next_review,
                before_scores=before, actions_snapshot=snapshot, created_at=now_iso()))
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error(f"recording a review of {risk_id}", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="risk.reviewed",
                 entity_type="risk", entity_id=risk_id,
                 detail={"review_id": review_id, "outcome": outcome, "changes": changes})
    if reset:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="risk.approval_reset", entity_type="risk", entity_id=risk_id,
                     detail={"from": old["approval_status"], "to": "DRAFT", "via": "review",
                             "fields": sorted(k for k in changes if k in gov.MATERIAL_FIELDS)})
    return {"id": review_id, "outcome": outcome, "next_review_at": next_review,
            "approval_reset": reset}


# ------------------------------------------------------------------ approval workflow

class SubmitIn(StrictModel):
    comment: str | None = None


class DecisionIn(StrictModel):
    decision: str
    comment: str | None = None


@risks_router.post("/{risk_id}/submit")
def submit_risk(risk_id: str, body: SubmitIn | None = None,
                user: Principal = Depends(require("risks", "edit"))):
    actor = _needs_login(user, "submit a risk")
    comment = ((body.comment if body else None) or "").strip() or None
    try:
        with engine.begin() as conn:
            r = _risk(conn, user.tenant_id, risk_id)
            if r["approval_status"] != "DRAFT":
                raise HTTPException(409, f"only a draft risk can be submitted; this one is "
                                         f"{r['approval_status'].lower()}")
            if r["inherent_likelihood"] is None or r["inherent_impact"] is None:
                raise HTTPException(400, "score the risk (inherent likelihood and impact) "
                                         "before submitting it for approval")
            now = now_iso()
            rk = t("risks")
            conn.execute(update(rk).where(rk.c.id == risk_id, rk.c.tenant_id == user.tenant_id)
                         .values(approval_status="SUBMITTED", submitted_at=now,
                                 submitted_by_user_id=actor, approval_comment=None, updated_at=now))
            gov.record_event(conn, tenant_id=user.tenant_id, risk_id=risk_id, action="SUBMITTED",
                             from_status="DRAFT", to_status="SUBMITTED", actor_user_id=actor,
                             comment=comment)
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error(f"submitting {risk_id}", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=actor, action="risk.submitted",
                 entity_type="risk", entity_id=risk_id, detail={"comment": comment})
    return {"ok": True, "approval_status": "SUBMITTED"}


@risks_router.post("/{risk_id}/decision")
def decide_risk(risk_id: str, body: DecisionIn, user: Principal = Depends(require("risks", "approve"))):
    actor = _needs_login(user, "decide a risk")
    decision = body.decision.strip().upper()
    if decision not in DECISIONS:
        raise HTTPException(400, "decision must be one of " + ", ".join(DECISIONS))
    comment = (body.comment or "").strip() or None
    if decision == "RETURNED" and not comment:
        raise HTTPException(400, "say why the risk is being returned")
    try:
        with engine.begin() as conn:
            r = _risk(conn, user.tenant_id, risk_id)
            if r["approval_status"] != "SUBMITTED":
                raise HTTPException(409, f"only a submitted risk can be decided; this one is "
                                         f"{r['approval_status'].lower()}")
            if (decision != "RETURNED" and r["submitted_by_user_id"] == actor
                    and not gov.is_super_admin(conn, user.tenant_id, actor)):
                raise HTTPException(409, "you submitted this risk, so someone else must approve "
                                         "or accept it")
            now = now_iso()
            to = "DRAFT" if decision == "RETURNED" else decision
            values = ({"approval_status": "DRAFT", "approved_at": None, "approved_by_user_id": None,
                       "approval_comment": comment}
                      if decision == "RETURNED" else
                      {"approval_status": decision, "approved_at": now, "approved_by_user_id": actor,
                       "approval_comment": comment})
            rk = t("risks")
            conn.execute(update(rk).where(rk.c.id == risk_id, rk.c.tenant_id == user.tenant_id)
                         .values(**values, updated_at=now))
            gov.record_event(conn, tenant_id=user.tenant_id, risk_id=risk_id, action=decision,
                             from_status="SUBMITTED", to_status=to, actor_user_id=actor,
                             comment=comment)
    except HTTPException:
        raise
    except Exception as e:
        raise _server_error(f"deciding {risk_id}", e)
    activity.log(tenant_id=user.tenant_id, actor_user_id=actor, action=f"risk.{decision.lower()}",
                 entity_type="risk", entity_id=risk_id,
                 detail={"comment": comment, "from": "SUBMITTED", "to": to})
    return {"ok": True, "approval_status": to}


@risks_router.get("/{risk_id}/approvals")
def list_approvals(risk_id: str, user: Principal = Depends(require("risks", "view")),
                   conn=Depends(get_conn)):
    r = _risk(conn, user.tenant_id, risk_id)
    ev = t("risk_approval_events")
    rows = [dict(x) for x in conn.execute(
        select(ev).where(ev.c.tenant_id == user.tenant_id, ev.c.risk_id == risk_id)
        .order_by(ev.c.seq)).mappings()]
    names = _user_names(conn, [x["actor_user_id"] for x in rows]
                        + [r["submitted_by_user_id"], r["approved_by_user_id"]])
    for x in rows:
        x["actor_name"] = names.get(x["actor_user_id"])
    return {"approval_status": r["approval_status"], "submitted_at": r["submitted_at"],
            "submitted_by_user_id": r["submitted_by_user_id"],
            "submitted_by_name": names.get(r["submitted_by_user_id"]),
            "approved_at": r["approved_at"], "approved_by_user_id": r["approved_by_user_id"],
            "approved_by_name": names.get(r["approved_by_user_id"]),
            "approval_comment": r["approval_comment"], "events": rows}


@risks_router.get("/{risk_id}/history")
def risk_history(risk_id: str, user: Principal = Depends(require("risks", "view")),
                 conn=Depends(get_conn)):
    """Every change recorded for this risk, newest first, from the tamper-evident activity log.
    Edits were not logged before 1.4.0, so the trail starts at the upgrade."""
    _risk(conn, user.tenant_id, risk_id)
    al = t("activity_log")
    rows = [dict(x) for x in conn.execute(
        select(al.c.id, al.c.seq, al.c.action, al.c.actor_user_id, al.c.actor_label,
               al.c.detail, al.c.created_at)
        .where(al.c.tenant_id == user.tenant_id, al.c.entity_type == "risk",
               al.c.entity_id == risk_id)
        .order_by(al.c.seq.desc())).mappings()]
    names = _user_names(conn, [x["actor_user_id"] for x in rows])
    for x in rows:
        x["actor_name"] = names.get(x["actor_user_id"]) or x.pop("actor_label", None)
        x.pop("actor_label", None)
        try:
            x["detail"] = json.loads(x["detail"]) if x["detail"] else None
        except ValueError:
            pass
    return rows
