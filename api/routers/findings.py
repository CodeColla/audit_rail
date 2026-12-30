"""#69 — every finding in the organisation in one register, whatever raised it.

A finding is org-level (R9): an auditor raises it inside an assessment (finding_assessments),
the vulnerability register raises it from a scan result (vulnerability_findings), or it has
neither link. `source` is derived from those links, never stored, so it cannot drift.

This is also where the CAPA columns that already live on `findings` (root cause, corrective
action, effectiveness check) are edited — the per-assessment PATCH predates them and stays as
it is for the audit workspace.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, case, exists, func, or_, select, update

from api.core import activity
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import IsoDate, StrictModel, now_iso

router = APIRouter(prefix="/findings", tags=["findings"])

STATUSES = ("open", "remediation", "closed", "accepted", "false_positive")
DONE = ("closed", "accepted", "false_positive")
SOURCES = ("audit", "vulnerability", "control_test", "manual")
# [1.5.0 #34 source]
SOURCES += ("privacy",)


def _from_privacy(tenant_id: str):
    """[1.5.0 #34] raised from a DPIA (dpia_findings)."""
    f, dpf = t("findings"), t("dpia_findings")
    return exists().where(dpf.c.finding_id == f.c.id, dpf.c.tenant_id == tenant_id)


# [1.5.0 #35 source]
SOURCES += ("vendor",)


def _from_vendor(tenant_id: str):
    """[#35] raised by a failed critical item in a vendor questionnaire."""
    f, vqf = t("findings"), t("vendor_questionnaire_findings")
    return exists().where(vqf.c.finding_id == f.c.id, vqf.c.tenant_id == tenant_id)


def _from_test(tenant_id: str):
    """[#37] raised by a failing automated control test (control_test_findings)."""
    f, ctf = t("findings"), t("control_test_findings")
    return exists().where(ctf.c.finding_id == f.c.id, ctf.c.tenant_id == tenant_id)


def _source_cols(tenant_id: str):
    f, fa, vf = t("findings"), t("finding_assessments"), t("vulnerability_findings")
    from_audit = exists().where(fa.c.finding_id == f.c.id, fa.c.tenant_id == tenant_id)
    from_vuln = exists().where(vf.c.finding_id == f.c.id, vf.c.tenant_id == tenant_id)
    # [1.5.0 #34 source]
    from_privacy = _from_privacy(tenant_id)
    # [1.5.0 #35 source]
    from_vendor = _from_vendor(tenant_id)
    source = case((from_audit, "audit"), (from_vuln, "vulnerability"),
                  (_from_test(tenant_id), "control_test"), (from_privacy, "privacy"),
                  (from_vendor, "vendor"), else_="manual")
    return from_audit, from_vuln, source


def _base(tenant_id: str):
    f, c, ppl = t("findings"), t("controls"), t("people")
    _a, _v, source = _source_cols(tenant_id)
    return (select(f, source.label("source"), c.c.code.label("control_code"),
                   ppl.c.full_name.label("owner_name"))
            .select_from(f.outerjoin(c, and_(c.c.id == f.c.control_id, c.c.tenant_id == f.c.tenant_id))
                         .outerjoin(ppl, and_(ppl.c.id == f.c.owner_person_id,
                                              ppl.c.tenant_id == f.c.tenant_id)))
            .where(f.c.tenant_id == tenant_id))


def _get(conn, tenant_id: str, finding_id: str) -> dict:
    f = t("findings")
    row = conn.execute(_base(tenant_id).where(f.c.id == finding_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "finding not found")
    return dict(row)


def _overdue(row: dict, today: str) -> bool:
    return bool(row.get("due_at") and row["status"] not in DONE and row["due_at"][:10] < today)


@router.get("")
def list_findings(status: str | None = Query(None, description="comma-separated; `active` = not done"),
                  source: str | None = Query(None, pattern=f"^({'|'.join(SOURCES)})$"),
                  control_id: str | None = Query(None),
                  owner: str | None = Query(None, description="a person id, or `none`"),
                  q: str | None = Query(None), overdue: bool = Query(False),
                  user: Principal = Depends(require("audits", "view")), conn=Depends(get_conn)):
    try:
        f = t("findings")
        from_audit, from_vuln, _src = _source_cols(user.tenant_id)
        stmt = _base(user.tenant_id)
        wanted = [s.strip().lower() for s in (status or "").split(",") if s.strip()]
        if wanted:
            expanded: set[str] = set()
            for s in wanted:
                if s == "active":
                    expanded |= {"open", "remediation"}
                elif s in STATUSES:
                    expanded.add(s)
                else:
                    raise HTTPException(400, f"status must be one of {', '.join(STATUSES)} or active")
            stmt = stmt.where(f.c.status.in_(sorted(expanded)))
        if source == "audit":
            stmt = stmt.where(from_audit)
        elif source == "vulnerability":
            stmt = stmt.where(~from_audit, from_vuln)
        elif source == "control_test":
            stmt = stmt.where(~from_audit, ~from_vuln, _from_test(user.tenant_id))
        elif source:
            # manual and every later source: the derived label itself, so "manual" never
            # swallows a finding a newer source raised.
            stmt = stmt.where(_src == source)
        if control_id:
            stmt = stmt.where(f.c.control_id == control_id)
        if owner == "none":
            stmt = stmt.where(f.c.owner_person_id.is_(None), f.c.owner_member_id.is_(None))
        elif owner:
            stmt = stmt.where(f.c.owner_person_id == owner)
        if q:
            like = f"%{q.strip().lower()}%"
            stmt = stmt.where(or_(func.lower(f.c.title).like(like),
                                  func.lower(f.c.reference).like(like)))
        today = now_iso()[:10]
        if overdue:
            stmt = stmt.where(f.c.status.notin_(DONE), f.c.due_at.isnot(None),
                              func.substr(f.c.due_at, 1, 10) < today)
        rows = conn.execute(stmt.order_by(
            case((f.c.status.in_(DONE), 1), else_=0), f.c.due_at.asc().nullslast(),
            f.c.created_at.desc()).limit(5000)).mappings()
        return [{**dict(r), "overdue": _overdue(dict(r), today)} for r in rows]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"list findings failed: {e!r}")
        raise HTTPException(500, "something went wrong — try again")


@router.get("/{finding_id}")
def finding_detail(finding_id: str, user: Principal = Depends(require("audits", "view")),
                   conn=Depends(get_conn)):
    try:
        tid = user.tenant_id
        out = _get(conn, tid, finding_id)
        out["overdue"] = _overdue(out, now_iso()[:10])
        fa, a = t("finding_assessments"), t("assessments")
        out["assessments"] = [dict(r) for r in conn.execute(
            select(a.c.id, a.c.title, fa.c.raised_at)
            .join(fa, and_(fa.c.assessment_id == a.c.id, fa.c.tenant_id == a.c.tenant_id))
            .where(fa.c.finding_id == finding_id, fa.c.tenant_id == tid)
            .order_by(fa.c.raised_at)).mappings()]
        v, vf = t("vulnerabilities"), t("vulnerability_findings")
        out["vulnerabilities"] = [dict(r) for r in conn.execute(
            select(v.c.id, v.c.title, v.c.severity, v.c.status, v.c.host, v.c.ip_address, v.c.port,
                   v.c.scanner_severity, v.c.severity_source, v.c.severity_reason)   # #95
            .join(vf, and_(vf.c.vulnerability_id == v.c.id, vf.c.tenant_id == v.c.tenant_id))
            .where(vf.c.finding_id == finding_id, vf.c.tenant_id == tid)).mappings()]
        ct, ctf = t("control_tests"), t("control_test_findings")
        out["control_tests"] = [dict(r) for r in conn.execute(
            select(ct.c.id, ct.c.name, ct.c.last_result, ctf.c.opened_at, ctf.c.resolved_at)
            .join(ctf, and_(ctf.c.test_id == ct.c.id, ctf.c.tenant_id == ct.c.tenant_id))
            .where(ctf.c.finding_id == finding_id, ctf.c.tenant_id == tid)).mappings()]
        vq, vqfd, tp = t("vendor_questionnaires"), t("vendor_questionnaire_findings"), t("third_parties")
        out["vendor_questionnaires"] = [dict(r) for r in conn.execute(
            select(vq.c.id, vq.c.template_name, vq.c.third_party_id, tp.c.name.label("third_party_name"))
            .join(vqfd, and_(vqfd.c.questionnaire_id == vq.c.id, vqfd.c.tenant_id == vq.c.tenant_id))
            .join(tp, and_(tp.c.id == vq.c.third_party_id, tp.c.tenant_id == vq.c.tenant_id))
            .where(vqfd.c.finding_id == finding_id, vqfd.c.tenant_id == tid).distinct()).mappings()]
        if out.get("risk_id"):
            rk = t("risks")
            r = conn.execute(select(rk.c.id, rk.c.reference, rk.c.title).where(
                rk.c.id == out["risk_id"], rk.c.tenant_id == tid)).mappings().first()
            out["risk"] = dict(r) if r else None
        else:
            out["risk"] = None
        return out
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"finding detail failed for {finding_id}: {e!r}")
        raise HTTPException(500, "something went wrong — try again")


class FindingCapaPatch(StrictModel):
    title: str | None = None
    owner_person_id: str | None = None
    due_at: IsoDate = None
    status: str | None = None
    control_id: str | None = None
    root_cause: str | None = None
    corrective_action: str | None = None
    effectiveness_check: str | None = None
    effectiveness_checked_at: IsoDate = None


def _in_tenant(conn, table: str, tenant_id: str, rid: str | None, what: str) -> None:
    if rid is None:
        return
    tb = t(table)
    if conn.execute(select(tb.c.id).where(tb.c.id == rid, tb.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, f"{what} not found in this organisation")


@router.patch("/{finding_id}")
def update_finding(finding_id: str, body: FindingCapaPatch,
                   user: Principal = Depends(require("audits", "edit"))):
    try:
        sent = body.model_dump(exclude_unset=True)
        if not sent:
            raise HTTPException(400, "nothing to update")
        if "status" in sent:
            if sent["status"] not in STATUSES:
                raise HTTPException(400, f"status must be one of {', '.join(STATUSES)}")
        if "title" in sent and not (sent["title"] or "").strip():
            raise HTTPException(400, "title cannot be empty")
        for k in ("root_cause", "corrective_action", "effectiveness_check"):
            if k in sent:
                sent[k] = (sent[k] or "").strip() or None
        f = t("findings")
        with engine.begin() as conn:
            row = conn.execute(select(f).where(f.c.id == finding_id, f.c.tenant_id == user.tenant_id)
                               .with_for_update()).mappings().first()
            if row is None:
                raise HTTPException(404, "finding not found")
            _in_tenant(conn, "people", user.tenant_id, sent.get("owner_person_id"), "owner")
            _in_tenant(conn, "controls", user.tenant_id, sent.get("control_id"), "control")
            if "status" in sent and sent["status"] != row["status"]:
                sent["closed_at"] = now_iso() if sent["status"] in DONE else None
            if sent.get("effectiveness_check") and "effectiveness_checked_at" not in sent \
                    and not row["effectiveness_checked_at"]:
                sent["effectiveness_checked_at"] = now_iso()
            sent["updated_at"] = now_iso()
            conn.execute(update(f).where(f.c.id == finding_id, f.c.tenant_id == user.tenant_id)
                         .values(**sent))
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="finding.updated", entity_type="finding", entity_id=finding_id,
                     detail={k: v for k, v in sent.items() if k in (
                         "status", "owner_person_id", "due_at", "control_id")}
                     | {"fields": sorted(k for k in sent if k != "updated_at")}
                     | ({"from_status": row["status"]} if "status" in sent else {}))
        return {"ok": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"update finding failed for {finding_id}: {e!r}")
        raise HTTPException(500, "something went wrong — try again")
