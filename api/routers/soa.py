"""Statement of Applicability, one per framework (#29).

Issue #29, decision 3: **every** framework gets its own SoA, not only ISO 27001. Per clause it
records whether the clause applies, a justification (required when it does not — the database
enforces that too, `as_na_needs_reason`), how far it is implemented, and the reasons for
including it. The reasons are never stored: `v_soa_reason_for_inclusion` derives them from the
organisation's risks, obligations and mapped controls.

Implementation status is optional per clause. Until someone sets it, the API offers a
suggestion from the readiness view (covered → implemented, no current proof → partial, not
mapped → not started) and marks it as suggested, so a fresh SoA is useful without inventing data.

"Export SoA" also stores the export as a document (`document_type='SOA'`, `write_mode='GENERATED'`,
`generator_key='soa'`), linked from `statements_of_applicability.document_id`. Each export
becomes the draft of that document, so it can go through the normal approval and publish flow.
A published version is frozen and publishing needs approvals (both enforced by the database),
which is why the snapshot is a draft and never published from here.

Gated on the `soa` module (view, edit), not `controls`: deciding what is in scope is an ISMS
sign-off that organisations often give to fewer people than those who edit controls.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import delete, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core import activity, webhooks
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import StrictModel, now_iso, today_iso
from api.domain import policy_templates, reports
from api.domain import readiness as readiness_domain
from api.domain import scope_rules  # [1.6.0 #86]
from api.rendering import branding, docx_export, render
from api.rendering.filenames import attachment

router = APIRouter(prefix="/frameworks", tags=["soa"])

IMPLEMENTATION = ("NOT_STARTED", "PLANNED", "PARTIAL", "IMPLEMENTED")
SUGGESTED = {"covered": "IMPLEMENTED", "stale": "PARTIAL", "uncovered": "NOT_STARTED"}
DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

#: `v_soa_reason_for_inclusion` is read with an explicit tenant filter as well as the SoA id.
#: Before #55 the view runs with its owner's rights (no RLS); after #55 it is security_invoker.
#: Filtering here keeps the result the same either way.
_REASONS_SQL = text("""
SELECT clause_id, by_risk_assessment, by_legal_requirement, by_contractual_obligation,
       by_business_requirement
  FROM v_soa_reason_for_inclusion
 WHERE soa_id = :soa AND tenant_id = :tenant
""")


def _framework(conn, tenant_id: str, framework_id: str) -> dict:
    fw = t("frameworks")
    row = conn.execute(select(fw).where(fw.c.id == framework_id,
                                        fw.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "framework not found")
    return dict(row)


def _soa(conn, tenant_id: str, framework: dict) -> dict:
    """The framework's SoA, created on first use. Safe against two first reads at once."""
    soa = t("statements_of_applicability")
    row = conn.execute(select(soa).where(soa.c.tenant_id == tenant_id,
                                         soa.c.framework_id == framework["id"])).mappings().first()
    if row is None:
        now = now_iso()
        conn.execute(pg_insert(soa).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, framework_id=framework["id"],
            name=f"Statement of Applicability — {framework['name']}",
            created_at=now, updated_at=now).on_conflict_do_nothing(
            index_elements=["tenant_id", "framework_id"]))
        row = conn.execute(select(soa).where(
            soa.c.tenant_id == tenant_id,
            soa.c.framework_id == framework["id"])).mappings().first()
    return dict(row)


def _document_state(conn, tenant_id: str, document_id: str | None) -> dict | None:
    if not document_id:
        return None
    d, dv = t("documents"), t("document_versions")
    doc = conn.execute(select(d.c.id, d.c.title, d.c.status, d.c.current_published_version_id)
                       .where(d.c.id == document_id, d.c.tenant_id == tenant_id)).mappings().first()
    if doc is None:
        return None
    latest = conn.execute(select(dv.c.version_label, dv.c.status, dv.c.updated_at)
                          .where(dv.c.document_id == document_id)
                          .order_by(dv.c.major.desc(), dv.c.minor.desc()).limit(1)).mappings().first()
    published = conn.execute(select(dv.c.version_label).where(
        dv.c.id == doc["current_published_version_id"])).scalar() \
        if doc["current_published_version_id"] else None
    return {"id": doc["id"], "title": doc["title"], "status": doc["status"],
            "latest_version": latest["version_label"] if latest else None,
            "latest_status": latest["status"] if latest else None,
            "published_version": published}


def _clause_documents(conn, tenant_id: str, soa_id: str) -> dict[str, list[dict]]:
    """#87: `clause id -> [{id, title, document_type}]`, the documents supporting each clause."""
    scd, d = t("soa_clause_documents"), t("documents")
    out: dict[str, list[dict]] = {}
    for r in conn.execute(
            select(scd.c.clause_id, d.c.id, d.c.title, d.c.document_type)
            .join(d, d.c.id == scd.c.document_id)
            .where(scd.c.soa_id == soa_id, scd.c.tenant_id == tenant_id)
            .order_by(d.c.title)).mappings():
        out.setdefault(r["clause_id"], []).append(
            {"id": r["id"], "title": r["title"], "document_type": r["document_type"]})
    return out


def _build(conn, tenant_id: str, framework: dict, soa: dict) -> dict:
    ready = readiness_domain.compute(conn, tenant_id, framework["id"])
    aps = t("applicability_statements")
    stored = {r["clause_id"]: dict(r) for r in conn.execute(
        select(aps).where(aps.c.soa_id == soa["id"], aps.c.tenant_id == tenant_id)).mappings()}
    reasons = {r["clause_id"]: dict(r) for r in conn.execute(
        _REASONS_SQL, {"soa": soa["id"], "tenant": tenant_id}).mappings()}
    supporting = _clause_documents(conn, tenant_id, soa["id"])   # [1.6.0 #87]

    clauses, impl_count = [], {k: 0 for k in IMPLEMENTATION}
    applicable = 0
    for c in ready["clauses"]:
        st = stored.get(c["id"], {})
        is_applicable = st.get("applicable", True)
        status = st.get("implementation_status")
        derived = status is None
        if derived:
            status = SUGGESTED[c["state"]]
        if is_applicable:
            applicable += 1
            impl_count[status] += 1
        r = reasons.get(c["id"], {})
        clauses.append({
            "clause_id": c["id"], "ref": c["ref"], "title": c["title"],
            "applicable": is_applicable, "justification": st.get("justification"),
            "implementation_status": status, "implementation_derived": derived,
            "readiness": c["state"],
            "controls": [x["code"] for x in c["controls"]],
            "reasons": {k: bool(r.get(k)) for k in reports.REASON_LABEL},
            "updated_at": st.get("updated_at"),
            "documents": supporting.get(c["id"], []),
        })
    doc = _document_state(conn, tenant_id, soa["document_id"])
    if doc is None:
        status = "NOT_EXPORTED"
    elif doc["latest_status"] == "PENDING_APPROVAL":
        status = "IN_APPROVAL"
    elif doc["latest_status"] == "DRAFT" or not doc["published_version"]:
        status = "DRAFT"
    else:
        status = "PUBLISHED"
    exported_by = None
    if soa["last_exported_by_user_id"]:
        exported_by = conn.execute(select(t("users").c.full_name).where(
            t("users").c.id == soa["last_exported_by_user_id"])).scalar()
    return {
        "framework": {k: framework[k] for k in ("id", "code", "name", "version", "source")},
        "soa": {"id": soa["id"], "name": soa["name"], "last_exported_at": soa["last_exported_at"],
                "last_exported_by": exported_by, "document": doc, "status": status},
        "summary": {"total": len(clauses), "applicable": applicable,
                    "not_applicable": len(clauses) - applicable, "implementation": impl_count},
        "clauses": clauses,
        # [1.6.0 #86] the ISMS scope profile: the page banner and the export's scope section
        "scope_profile": scope_rules.soa_scope(conn, tenant_id, soa["id"]),
    }


def _render(conn, tenant_id: str, framework: dict, data: dict, fmt: str,
            version_label: str, status: str) -> tuple[bytes, str]:
    body = reports.soa_html(framework, data, today_iso())
    title = f"Statement of Applicability — {framework['name']}"
    brand = branding.letterhead(conn, tenant_id)
    if fmt == "pdf":
        out, _engine = render.render_pdf(
            title=title, body_md=body, classification="INTERNAL", version_label=version_label,
            status=status, content_format="HTML", org=brand["org"],
            logo_data_uri=brand["logo_data_uri"], logo_w=brand["width"], logo_h=brand["height"])
        return out, "application/pdf"
    out = docx_export.render_docx(
        title=title, body_html=body, classification="INTERNAL", version_label=version_label,
        status=status, content_format="HTML", org=brand["org"], logo=brand["logo"],
        logo_mime=brand["logo_mime"])
    return out, DOCX_MIME


def _filename(framework: dict, fmt: str) -> str:
    return f"{framework['code']} Statement of Applicability {today_iso()}.{fmt}"


# ─────────────────────────────────────────────────────────────── read

@router.get("/{framework_id}/soa")
def get_soa(framework_id: str, user: Principal = Depends(require("soa", "view"))):
    """The framework's SoA, created on first read."""
    with engine.begin() as conn:
        f = _framework(conn, user.tenant_id, framework_id)
        return _build(conn, user.tenant_id, f, _soa(conn, user.tenant_id, f))


# ─────────────────────────────────────────────────────────────── edit one clause

class ClauseIn(StrictModel):
    applicable: bool | None = None
    justification: str | None = None
    #: Send null to clear it and go back to the suggestion from readiness.
    implementation_status: str | None = None


@router.patch("/{framework_id}/soa/clauses/{clause_id}")
def update_clause(framework_id: str, clause_id: str, body: ClauseIn,
                  user: Principal = Depends(require("soa", "edit"))):
    sent = body.model_fields_set
    if not sent:
        raise HTTPException(400, "nothing to update")
    if "implementation_status" in sent and body.implementation_status is not None \
            and body.implementation_status not in IMPLEMENTATION:
        raise HTTPException(400, "implementation_status must be one of: " + ", ".join(IMPLEMENTATION))
    aps, fc = t("applicability_statements"), t("framework_clauses")
    with engine.begin() as conn:
        f = _framework(conn, user.tenant_id, framework_id)
        if conn.execute(select(fc.c.id).where(
                fc.c.id == clause_id, fc.c.framework_id == framework_id,
                fc.c.tenant_id == user.tenant_id)).first() is None:
            raise HTTPException(404, "clause not found in this framework")
        soa = _soa(conn, user.tenant_id, f)
        cur = conn.execute(select(aps).where(aps.c.soa_id == soa["id"],
                                             aps.c.clause_id == clause_id)).mappings().first()
        row = {"applicable": cur["applicable"] if cur else True,
               "justification": cur["justification"] if cur else None,
               "implementation_status": cur["implementation_status"] if cur else None}
        if "applicable" in sent:
            if body.applicable is None:
                raise HTTPException(400, "applicable must be true or false")
            row["applicable"] = body.applicable
        if "justification" in sent:
            row["justification"] = (body.justification or "").strip() or None
        if "implementation_status" in sent:
            row["implementation_status"] = body.implementation_status
        if not row["applicable"] and not row["justification"]:
            raise HTTPException(400, "a justification is required when a clause is not applicable")
        now = now_iso()
        vals = {**row, "updated_at": now, "updated_by_user_id": user.user_id}
        conn.execute(pg_insert(aps).values(
            id=str(uuid.uuid4()), tenant_id=user.tenant_id, soa_id=soa["id"],
            clause_id=clause_id, **vals).on_conflict_do_update(
            index_elements=["soa_id", "clause_id"], set_=vals))
        conn.execute(update(t("statements_of_applicability")).where(
            t("statements_of_applicability").c.id == soa["id"]).values(updated_at=now))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="soa.clause_updated", entity_type="framework_clause",
                 entity_id=clause_id,
                 detail={"framework_id": framework_id, **{k: row[k] for k in row if k in sent}})
    return {"ok": True, **row}


# ─────────────────────────────────────────────────────────────── supporting documents (#87)

def _soa_clause(conn, user: Principal, framework_id: str, clause_id: str, document_id: str) -> dict:
    """The framework's SoA, after checking the clause belongs to the framework and the
    document to the organisation."""
    fc, d = t("framework_clauses"), t("documents")
    f = _framework(conn, user.tenant_id, framework_id)
    if conn.execute(select(fc.c.id).where(
            fc.c.id == clause_id, fc.c.framework_id == framework_id,
            fc.c.tenant_id == user.tenant_id)).first() is None:
        raise HTTPException(404, "clause not found in this framework")
    if conn.execute(select(d.c.id).where(
            d.c.id == document_id, d.c.tenant_id == user.tenant_id)).first() is None:
        raise HTTPException(404, "document not found")
    return _soa(conn, user.tenant_id, f)


class ClauseDocumentIn(StrictModel):
    document_id: str


@router.post("/{framework_id}/soa/clauses/{clause_id}/documents", status_code=201)
def link_clause_document(framework_id: str, clause_id: str, body: ClauseDocumentIn,
                         user: Principal = Depends(require("soa", "edit"))):
    scd = t("soa_clause_documents")
    with engine.begin() as conn:
        soa = _soa_clause(conn, user, framework_id, clause_id, body.document_id)
        conn.execute(pg_insert(scd).values(
            tenant_id=user.tenant_id, soa_id=soa["id"], clause_id=clause_id,
            document_id=body.document_id, created_by_user_id=user.user_id,
            created_at=now_iso()).on_conflict_do_nothing())
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="soa.clause_document_linked", entity_type="framework_clause",
                 entity_id=clause_id,
                 detail={"framework_id": framework_id, "document_id": body.document_id})
    return {"ok": True}


@router.delete("/{framework_id}/soa/clauses/{clause_id}/documents/{document_id}")
def unlink_clause_document(framework_id: str, clause_id: str, document_id: str,
                           user: Principal = Depends(require("soa", "edit"))):
    scd = t("soa_clause_documents")
    with engine.begin() as conn:
        soa = _soa_clause(conn, user, framework_id, clause_id, document_id)
        conn.execute(delete(scd).where(
            scd.c.soa_id == soa["id"], scd.c.clause_id == clause_id,
            scd.c.document_id == document_id, scd.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="soa.clause_document_unlinked", entity_type="framework_clause",
                 entity_id=clause_id, detail={"framework_id": framework_id, "document_id": document_id})
    return {"ok": True}


# ─────────────────────────────────────────────────────────────── download and export

@router.get("/{framework_id}/soa/export.{fmt}")
def download_soa(framework_id: str, fmt: str,
                 user: Principal = Depends(require("soa", "view"))):
    """The SoA as it stands, PDF or DOCX. Stores nothing (see `snapshot` for that)."""
    if fmt not in ("pdf", "docx"):
        raise HTTPException(404, "format must be pdf or docx")
    try:
        with engine.begin() as conn:
            f = _framework(conn, user.tenant_id, framework_id)
            data = _build(conn, user.tenant_id, f, _soa(conn, user.tenant_id, f))
            out, mime = _render(conn, user.tenant_id, f, data, fmt, today_iso(), "CURRENT")
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"SoA download failed for framework {framework_id}: {e}")
        raise HTTPException(500, "could not build the SoA — try again")
    return Response(out, media_type=mime,
                    headers={"Content-Disposition": attachment(_filename(f, fmt))})


@router.post("/{framework_id}/soa/snapshot")
def snapshot_soa(framework_id: str, format: str = Query("pdf", pattern="^(pdf|docx)$"),
                 user: Principal = Depends(require("soa", "edit"))):
    """Export the SoA and store it as the draft of the framework's SoA document."""
    d, dv, soa_t = t("documents"), t("document_versions"), t("statements_of_applicability")
    try:
        with engine.begin() as conn:
            f = _framework(conn, user.tenant_id, framework_id)
            soa = _soa(conn, user.tenant_id, f)
            # Serialise two exports of the same SoA, so they cannot both open a new version.
            conn.execute(select(soa_t.c.id).where(soa_t.c.id == soa["id"]).with_for_update())
            data = _build(conn, user.tenant_id, f, soa)
            body = reports.soa_html(f, data, today_iso())
            now = now_iso()
            member = policy_templates.member_id(conn, user.tenant_id, user.user_id)

            doc = None
            if soa["document_id"]:
                doc = conn.execute(select(d).where(
                    d.c.id == soa["document_id"], d.c.tenant_id == user.tenant_id,
                    d.c.status == "ACTIVE")).mappings().first()
            if doc is None:
                owner = policy_templates.default_owner(conn, user.tenant_id, user.user_id)
                if owner is None:
                    raise HTTPException(400, "add yourself to People first: the SoA document "
                                             "needs an owner")
                doc_id = str(uuid.uuid4())
                conn.execute(insert(d).values(
                    id=doc_id, tenant_id=user.tenant_id, title=soa["name"],
                    description=f"Statement of Applicability for {f['name']}, exported from "
                                f"Controls → Certification.",
                    document_type="SOA", classification="INTERNAL", write_mode="GENERATED",
                    generator_key="soa", owner_person_id=owner, review_cadence_months=12,
                    status="ACTIVE", created_at=now, updated_at=now))
                conn.execute(update(soa_t).where(soa_t.c.id == soa["id"]).values(
                    document_id=doc_id))
            else:
                doc_id = doc["id"]

            versions = conn.execute(select(dv).where(dv.c.document_id == doc_id).order_by(
                dv.c.major.desc(), dv.c.minor.desc())).mappings().all()
            if any(v["status"] == "PENDING_APPROVAL" for v in versions):
                raise HTTPException(409, "the last SoA export is waiting for approval in "
                                         "Documents: approve or reject it before exporting again")
            draft = next((v for v in versions if v["status"] == "DRAFT"), None)
            if draft:
                conn.execute(update(dv).where(dv.c.id == draft["id"]).values(
                    content=body, content_format="HTML", updated_at=now))
                label = draft["version_label"]
            else:
                base = next((v for v in versions if v["status"] == "PUBLISHED"),
                            versions[0] if versions else None)
                major, minor = (base["major"], base["minor"] + 1) if base else (1, 0)
                conn.execute(insert(dv).values(
                    id=str(uuid.uuid4()), tenant_id=user.tenant_id, document_id=doc_id,
                    major=major, minor=minor, content=body, content_format="HTML",
                    status="DRAFT", created_by_member_id=member, created_at=now, updated_at=now))
                label = f"{major}.{minor}"
            conn.execute(update(soa_t).where(soa_t.c.id == soa["id"]).values(
                last_exported_at=now, last_exported_by_user_id=user.user_id))
            out, mime = _render(conn, user.tenant_id, f, data, format, label, "DRAFT")
            webhooks.emit(conn, tenant_id=user.tenant_id, event_type="soa.exported",
                          data={"framework_id": framework_id, "soa_id": soa["id"],
                                "document_id": doc_id, "version_label": label})
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"SoA export failed for framework {framework_id}: {e}")
        raise HTTPException(500, "could not export the SoA — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="soa.exported", entity_type="document", entity_id=doc_id,
                 detail={"framework_id": framework_id, "version": label, "format": format,
                         "summary": {k: data["summary"][k]
                                     for k in ("total", "applicable", "not_applicable")}})
    return Response(out, media_type=mime, headers={
        "Content-Disposition": attachment(_filename(f, format)),
        "X-Document-Id": doc_id, "X-Document-Version": label,
        "Access-Control-Expose-Headers": "X-Document-Id, X-Document-Version"})
