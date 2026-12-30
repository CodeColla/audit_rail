"""Policy template library (#29): browse, preview, use, load the starter set, save as template.

A template is an ordinary `documents` row with `document_type = 'TEMPLATE'` (its text is the
document's version content), so editing and deleting a template go through the existing
document routes and editor. This router adds what is specific to templates. Clause tags live in
`policy_template_clauses`.

**Templates are starting text, never live copies.** "Use template" copies the text into a new
POLICY draft that keeps a pointer to the template (`created_from_document_id`, ON DELETE SET
NULL). Editing or deleting the template afterwards changes nothing in documents made from it.

Permissions are the `documents` module's: view to browse and preview, add to use a template,
load the starter set or save a published policy as a template.
"""

from __future__ import annotations

import html
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, insert, select

from api.core import activity
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import StrictModel, now_iso
from api.domain import policy_templates as catalogue
from api.domain.readiness import template_usage
from api.rendering import render
from api.rendering.html_sanitize import sanitize_document_html

router = APIRouter(prefix="/policy-templates", tags=["policy-templates"])
documents_router = APIRouter(prefix="/documents", tags=["policy-templates"])

OPEN = ("DRAFT", "PENDING_APPROVAL")


def _template(conn, tenant_id: str, template_id: str) -> dict:
    d = t("documents")
    row = conn.execute(select(d).where(
        d.c.id == template_id, d.c.tenant_id == tenant_id,
        d.c.document_type == "TEMPLATE")).mappings().first()
    if row is None:
        raise HTTPException(404, "template not found")
    return dict(row)


def _text_version(conn, doc: dict) -> dict | None:
    """The text a template stands for: its open draft (the template as being edited), else
    its published version, else its newest version."""
    dv = t("document_versions")
    versions = [dict(r) for r in conn.execute(select(dv).where(
        dv.c.document_id == doc["id"]).order_by(dv.c.major.desc(), dv.c.minor.desc())).mappings()]
    return (next((v for v in versions if v["status"] in OPEN), None)
            or next((v for v in versions if v["id"] == doc["current_published_version_id"]), None)
            or (versions[0] if versions else None))


def _as_html(content: str, fmt: str) -> str:
    if fmt == "DIAGRAM":
        # #87: a scene has no HTML projection here; the picture lives in its snapshot.
        return "<p><em>A diagram — open it to see the canvas.</em></p>"
    if fmt == "SHEET":
        return sanitize_document_html(render.sheet_json_to_html(content))
    if fmt == "HTML":
        return sanitize_document_html(content)
    return sanitize_document_html(render.md_to_html(content))


def _tags(conn, tenant_id: str, doc_ids: list[str]) -> dict[str, list[dict]]:
    """`template id -> [{clause id, ref, framework id/code/label}]`."""
    if not doc_ids:
        return {}
    ptc, fc, fw = t("policy_template_clauses"), t("framework_clauses"), t("frameworks")
    out: dict[str, list[dict]] = {}
    rows = conn.execute(
        select(ptc.c.document_id, fc.c.id, fc.c.ref, fc.c.sort_order, fw.c.id.label("fid"),
               fw.c.code, fw.c.name)
        .select_from(ptc.join(fc, fc.c.id == ptc.c.clause_id)
                     .join(fw, fw.c.id == fc.c.framework_id))
        .where(ptc.c.tenant_id == tenant_id, ptc.c.document_id.in_(doc_ids))
        .order_by(fw.c.code, fc.c.sort_order, fc.c.ref)).mappings()
    for r in rows:
        out.setdefault(r["document_id"], []).append({
            "id": r["id"], "ref": r["ref"], "framework_id": r["fid"],
            "framework_code": r["code"],
            "framework_label": catalogue.FRAMEWORK_SHORT.get(r["code"], r["code"])})
    return out


def _frameworks_of(tags: list[dict]) -> list[dict]:
    seen: dict[str, dict] = {}
    for c in tags:
        seen.setdefault(c["framework_id"], {"id": c["framework_id"], "code": c["framework_code"],
                                            "label": c["framework_label"]})
    return list(seen.values())


def _summary(doc: dict, tags: list[dict], usage: dict) -> dict:
    return {
        "id": doc["id"], "title": doc["title"], "description": doc["description"],
        "source": "BUILT_IN" if doc["template_source_key"] else "ORGANISATION",
        "template_source_key": doc["template_source_key"], "status": doc["status"],
        "frameworks": _frameworks_of(tags), "clauses": tags,
        "usage": usage or {"status": "missing", "document_id": None, "document_title": None},
        "updated_at": doc["updated_at"],
    }


# ─────────────────────────────────────────────────────────────── browse

@router.get("")
def list_templates(framework: str | None = Query(None, description="framework id, or 'organisation'"),
                   q: str | None = Query(None),
                   user: Principal = Depends(require("documents", "view")),
                   conn=Depends(get_conn)):
    d = t("documents")
    docs = [dict(r) for r in conn.execute(select(d).where(
        d.c.tenant_id == user.tenant_id, d.c.document_type == "TEMPLATE",
        d.c.status == "ACTIVE").order_by(d.c.title)).mappings()]
    tags = _tags(conn, user.tenant_id, [x["id"] for x in docs])
    usage = template_usage(conn, user.tenant_id)
    items = [_summary(x, tags.get(x["id"], []), usage.get(x["id"])) for x in docs]

    # Chip counts cover the whole library, so they do not jump while someone types a search.
    fw_counts: dict[str, dict] = {}
    for it in items:
        for f in it["frameworks"]:
            fw_counts.setdefault(f["id"], {**f, "count": 0})["count"] += 1
    counts = {"all": len(items),
              "organisation": sum(1 for it in items if it["source"] == "ORGANISATION"),
              "frameworks": sorted(fw_counts.values(), key=lambda f: f["code"])}

    if framework == "organisation":
        items = [it for it in items if it["source"] == "ORGANISATION"]
    elif framework:
        items = [it for it in items if any(f["id"] == framework for f in it["frameworks"])]
    if q and q.strip():
        needle = q.strip().lower()
        items = [it for it in items if needle in it["title"].lower()
                 or needle in (it["description"] or "").lower()]

    have = set(conn.execute(select(d.c.template_source_key).where(
        d.c.tenant_id == user.tenant_id, d.c.template_source_key.is_not(None))).scalars())
    return {"templates": items, "counts": counts,
            "builtins_total": len(catalogue.CATALOGUE),
            "builtins_missing": sum(1 for b in catalogue.CATALOGUE if b.key not in have)}


@router.get("/{template_id}")
def template_detail(template_id: str, user: Principal = Depends(require("documents", "view")),
                    conn=Depends(get_conn)):
    doc = _template(conn, user.tenant_id, template_id)
    ver = _text_version(conn, doc)
    tags = _tags(conn, user.tenant_id, [doc["id"]]).get(doc["id"], [])
    usage = template_usage(conn, user.tenant_id).get(doc["id"])
    d, dv = t("documents"), t("document_versions")
    derived = []
    for r in conn.execute(select(d.c.id, d.c.title, d.c.status, d.c.current_published_version_id)
                          .where(d.c.tenant_id == user.tenant_id,
                                 d.c.created_from_document_id == doc["id"],
                                 d.c.document_type != "TEMPLATE")
                          .order_by(d.c.title)).mappings():
        pub = conn.execute(select(dv.c.version_label).where(
            dv.c.id == r["current_published_version_id"])).scalar() \
            if r["current_published_version_id"] else None
        derived.append({"id": r["id"], "title": r["title"], "status": r["status"],
                        "published_version": pub})
    return {**_summary(doc, tags, usage),
            "version_label": ver["version_label"] if ver else None,
            "content_format": ver["content_format"] if ver else "HTML",
            "content_html": _as_html(ver["content"] or "", ver["content_format"]) if ver else "",
            "documents": derived}


# ─────────────────────────────────────────────────────────────── load the starter set

@router.post("/load-builtins")
def load_builtins(user: Principal = Depends(require("documents", "add"))):
    """Copy any missing built-in templates into the organisation. Safe to repeat."""
    try:
        with engine.begin() as conn:
            owner = catalogue.default_owner(conn, user.tenant_id, user.user_id)
            if owner is None:
                raise HTTPException(400, "add yourself to People first: templates need an owner")
            made = catalogue.seed(conn, user.tenant_id, owner,
                                  catalogue.member_id(conn, user.tenant_id, user.user_id))
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"loading built-in templates failed for tenant {user.tenant_id}: {e}")
        raise HTTPException(500, "could not load the starter templates — try again")
    if made:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="policy_template.builtins_loaded", entity_type="tenant",
                     entity_id=user.tenant_id, detail={"created": made})
    return {"created": made, "total": len(catalogue.CATALOGUE)}


# ─────────────────────────────────────────────────────────────── use a template

class UseIn(StrictModel):
    title: str | None = None
    owner_person_id: str | None = None


@router.post("/{template_id}/use", status_code=201)
def use_template(template_id: str, body: UseIn | None = None,
                 user: Principal = Depends(require("documents", "add"))):
    """Start a POLICY draft (v1.0) from a template. It then follows the normal approval rules."""
    body = body or UseIn()
    d, dv, ppl = t("documents"), t("document_versions"), t("people")
    with engine.begin() as conn:
        tpl = _template(conn, user.tenant_id, template_id)
        if tpl["status"] != "ACTIVE":
            raise HTTPException(409, "this template is archived — restore it first")
        ver = _text_version(conn, tpl)
        owner = body.owner_person_id
        if owner:
            if conn.execute(select(ppl.c.id).where(
                    ppl.c.id == owner, ppl.c.tenant_id == user.tenant_id)).first() is None:
                raise HTTPException(400, "owner must be a person in this organisation")
        else:
            owner = catalogue.default_owner(conn, user.tenant_id, user.user_id)
            if owner is None:
                raise HTTPException(400, "pick an owner for the new document")
        title = (body.title or "").strip() or tpl["title"]
        fmt = ver["content_format"] if ver else "HTML"
        content = ver["content"] if ver else ""
        if fmt not in ("SHEET", "DIAGRAM"):
            org = conn.execute(select(t("tenants").c.name).where(
                t("tenants").c.id == user.tenant_id)).scalar() or ""
            content = content.replace(catalogue.ORG_PLACEHOLDER,
                                      html.escape(org) if fmt == "HTML" else org)
        if fmt == "HTML":
            content = sanitize_document_html(content)
        doc_id, ver_id, now = str(uuid.uuid4()), str(uuid.uuid4()), now_iso()
        conn.execute(insert(d).values(
            id=doc_id, tenant_id=user.tenant_id, title=title, description=tpl["description"],
            document_type="DIAGRAM" if fmt == "DIAGRAM" else "POLICY",
            classification=tpl["classification"] or "INTERNAL",
            write_mode="AUTHORED", owner_person_id=owner, review_cadence_months=12,
            status="ACTIVE", created_from_document_id=tpl["id"], created_at=now, updated_at=now))
        conn.execute(insert(dv).values(
            id=ver_id, tenant_id=user.tenant_id, document_id=doc_id, major=1, minor=0,
            content=content, content_format=fmt, status="DRAFT",
            created_by_member_id=catalogue.member_id(conn, user.tenant_id, user.user_id),
            created_at=now, updated_at=now))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="policy_template.used", entity_type="document", entity_id=doc_id,
                 detail={"template_id": tpl["id"], "template": tpl["title"], "title": title})
    return {"id": doc_id, "version_id": ver_id}


# ─────────────────────────────────────────────────────────────── save a policy as a template

class SaveAsTemplateIn(StrictModel):
    title: str | None = None
    description: str | None = None


@documents_router.post("/{doc_id}/save-as-template", status_code=201)
def save_as_template(doc_id: str, body: SaveAsTemplateIn | None = None,
                     user: Principal = Depends(require("documents", "add"))):
    """Copy a document's published text into a new TEMPLATE, tagged with the clauses of the
    controls the document is linked to."""
    body = body or SaveAsTemplateIn()
    d, dv = t("documents"), t("document_versions")
    cd, ccm, ptc = t("control_documents"), t("control_clause_map"), t("policy_template_clauses")
    with engine.begin() as conn:
        src = conn.execute(select(d).where(d.c.id == doc_id, d.c.tenant_id == user.tenant_id)
                           ).mappings().first()
        if src is None:
            raise HTTPException(404, "document not found")
        if src["document_type"] == "TEMPLATE":
            raise HTTPException(400, "this is already a template")
        if not src["current_published_version_id"]:
            raise HTTPException(409, "publish the document first: a template is made from its "
                                     "published text")
        pub = conn.execute(select(dv).where(
            dv.c.id == src["current_published_version_id"])).mappings().first()
        owner = catalogue.default_owner(conn, user.tenant_id, user.user_id) \
            or src["owner_person_id"]
        clause_ids = list(conn.execute(
            select(func.distinct(ccm.c.clause_id))
            .select_from(cd.join(ccm, ccm.c.control_id == cd.c.control_id))
            .where(cd.c.document_id == doc_id, cd.c.tenant_id == user.tenant_id,
                   ccm.c.tenant_id == user.tenant_id)).scalars())
        tpl_id, now = str(uuid.uuid4()), now_iso()
        title = (body.title or "").strip() or f"{src['title']} (template)"
        conn.execute(insert(d).values(
            id=tpl_id, tenant_id=user.tenant_id, title=title,
            description=(body.description or "").strip() or src["description"],
            document_type="TEMPLATE", classification=src["classification"],
            write_mode="AUTHORED", owner_person_id=owner, review_cadence_months=None,
            status="ACTIVE", created_from_document_id=src["id"], created_at=now, updated_at=now))
        conn.execute(insert(dv).values(
            id=str(uuid.uuid4()), tenant_id=user.tenant_id, document_id=tpl_id, major=1, minor=0,
            content=pub["content"], content_format=pub["content_format"], status="DRAFT",
            created_by_member_id=catalogue.member_id(conn, user.tenant_id, user.user_id),
            created_at=now, updated_at=now))
        if clause_ids:
            conn.execute(insert(ptc), [{"tenant_id": user.tenant_id, "document_id": tpl_id,
                                        "clause_id": c, "created_at": now} for c in clause_ids])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="policy_template.saved_from_document", entity_type="document",
                 entity_id=tpl_id, detail={"source_document_id": doc_id,
                                           "version": pub["version_label"],
                                           "clauses": len(clause_ids)})
    return {"id": tpl_id, "clauses": len(clause_ids)}
