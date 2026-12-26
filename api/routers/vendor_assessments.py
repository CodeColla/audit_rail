"""#35 — vendor assessments, the staff side: templates, tiers, questionnaires, review, decide.

Two routers:

* `router` (no prefix) for paths under `/third-parties/{tp_id}/…` with three or more segments.
  `registers.router` is mounted first and its `GET /third-parties/{tp_id}` captures any
  two-segment `/third-parties/<word>` path, so nothing new may live there.
* `agg_router` (`/vendor-assessments`) for everything that spans vendors.

Permissions reuse the third_parties module: recording a vendor assessment's outcome was already
`third_parties.edit`, and a questionnaire is the workflow that produces that same record.
Copying from an audit template also needs `audits.view`; filing anything as evidence needs
`evidence.add`. The raw vendor token is returned once, by send / reopen, and never again: the
API stores only its sha256.
"""

from __future__ import annotations

import csv
import functools
import inspect
import io
import json
import re
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import Field
from sqlalchemy import and_, delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from api.core import activity, mailer, storage, webhooks
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import MODULE_LABELS, load_permissions, require
from api.core.util import IsoDate, StrictModel, now_iso, today_iso
from api.domain import email_outbox
from api.domain import vendor_assessments as va
from api.domain import vendor_catalog, vendor_scoring
from api.rendering.filenames import attachment
from api.routers.registers import ASSESS_OUTCOME, IMPACT, SENSITIVITY

router = APIRouter(tags=["vendor assessments"])
agg_router = APIRouter(prefix="/vendor-assessments", tags=["vendor assessments"])

OPEN_STATUSES = ("DRAFT", "SENT", "SUBMITTED")
REVIEW_STATUSES = ("PENDING", "ACCEPTED", "NEEDS_INFO", "REJECTED")
_SCALE_VALUE = re.compile(r"^[a-z0-9_]{1,32}$")
_EMAIL = re.compile(r"^[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[^@\s<>\"',;]+$")
DEFAULT_SCALE = ["yes", "partial", "no", "na"]


def _safe(what: str):
    """The api/CLAUDE.md route pattern: intentional HTTP errors pass through unchanged;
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


# ── helpers ─────────────────────────────────────────────────────────────────────────────

def _can(user: Principal, module: str, action: str) -> bool:
    return (module, action) in load_permissions(user)


def _also(user: Principal, module: str, action: str) -> None:
    if not _can(user, module, action):
        raise HTTPException(403, f"You do not have permission to {action} "
                                 f"{MODULE_LABELS.get(module, module)}.")


def _member_id(conn, user: Principal) -> str | None:
    m = t("tenant_members")
    return conn.execute(select(m.c.id).where(m.c.tenant_id == user.tenant_id,
                                             m.c.user_id == user.user_id)).scalar()


def _org_name(conn, tenant_id: str) -> str:
    return conn.execute(select(t("tenants").c.name).where(t("tenants").c.id == tenant_id)).scalar() or ""


def _vendor(conn, tenant_id: str, tp_id: str) -> dict:
    tp = t("third_parties")
    row = conn.execute(select(tp).where(tp.c.id == tp_id, tp.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "third party not found")
    return dict(row)


def _template(conn, tenant_id: str, template_id: str) -> dict:
    vt = t("vendor_questionnaire_templates")
    row = conn.execute(select(vt).where(vt.c.id == template_id, vt.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "template not found")
    return dict(row)


def _item(conn, tenant_id: str, template_id: str, item_id: str) -> dict:
    ti = t("vendor_questionnaire_template_items")
    row = conn.execute(select(ti).where(ti.c.id == item_id, ti.c.template_id == template_id,
                                        ti.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "question not found")
    return dict(row)


def _questionnaire(conn, tenant_id: str, qid: str, *, lock: bool = False) -> dict:
    vq = t("vendor_questionnaires")
    stmt = select(vq).where(vq.c.id == qid, vq.c.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "questionnaire not found")
    return dict(row)


def _public(q: dict) -> dict:
    """A questionnaire row for the staff UI: never the token hash."""
    out = {k: v for k, v in q.items() if k != "token_hash"}
    out["link_state"] = va.link_state(q)
    out["submitted_ip"] = str(q["submitted_ip"]) if q.get("submitted_ip") else None
    return out


def _control_must_exist(conn, tenant_id: str, control_id: str | None) -> None:
    if control_id and conn.execute(select(t("controls").c.id).where(
            t("controls").c.id == control_id, t("controls").c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, "control not found in this organisation")


def _scale(values: list[str] | None) -> list[str]:
    if values is None:
        return list(DEFAULT_SCALE)
    out: list[str] = []
    for v in values:
        v = (v or "").strip().lower()
        if not _SCALE_VALUE.match(v):
            raise HTTPException(400, "response values must be 1–32 lower-case letters, digits or _")
        if v not in out:
            out.append(v)
    if not 1 <= len(out) <= 10:
        raise HTTPException(400, "a question needs between 1 and 10 response values")
    return out


def _check_email(email: str | None) -> str | None:
    email = (email or "").strip().lower() or None
    if email and (len(email) > 254 or not _EMAIL.match(email)):
        raise HTTPException(400, "respondent email is not a valid address")
    return email


def _link_days(days: int | None) -> int:
    days = va.DEFAULT_LINK_DAYS if days is None else days
    if not 1 <= days <= va.MAX_LINK_DAYS:
        raise HTTPException(400, f"a link can be valid for 1 to {va.MAX_LINK_DAYS} days")
    return days


# ── templates ───────────────────────────────────────────────────────────────────────────

class TemplateIn(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(None, max_length=4000)
    version_label: str | None = Field(None, max_length=40)
    intro_text: str | None = Field(None, max_length=4000)
    scoring_config: dict | None = None


class TemplatePatch(StrictModel):
    name: str | None = Field(None, min_length=1, max_length=200)
    description: str | None = Field(None, max_length=4000)
    version_label: str | None = Field(None, min_length=1, max_length=40)
    intro_text: str | None = Field(None, max_length=4000)
    scoring_config: dict | None = None


class ItemIn(StrictModel):
    section: str | None = Field(None, max_length=200)
    number: str | None = Field(None, max_length=40)
    text: str = Field(min_length=1, max_length=4000)
    guidance: str | None = Field(None, max_length=4000)
    response_scale: list[str] | None = None
    fail_values: list[str] | None = None
    weight: float = Field(1, gt=0, le=100)
    is_critical: bool = False
    evidence_requested: bool = False
    control_id: str | None = None


class ItemPatch(StrictModel):
    section: str | None = Field(None, max_length=200)
    number: str | None = Field(None, max_length=40)
    text: str | None = Field(None, min_length=1, max_length=4000)
    guidance: str | None = Field(None, max_length=4000)
    response_scale: list[str] | None = None
    fail_values: list[str] | None = None
    weight: float | None = Field(None, gt=0, le=100)
    is_critical: bool | None = None
    evidence_requested: bool | None = None
    control_id: str | None = None


class OrderIn(StrictModel):
    item_ids: list[str] = Field(max_length=1000)


def _check_config(cfg: dict | None) -> dict:
    if cfg is None:
        return {}
    problem = vendor_scoring.validate_config(cfg)
    if problem:
        raise HTTPException(400, problem)
    return cfg


def _fail_values(scale: list[str], fail: list[str] | None) -> list[str]:
    if fail is None:
        return ["no"] if "no" in scale else []
    fail = [f.strip().lower() for f in fail]
    if not set(fail) <= set(scale):
        raise HTTPException(400, "failing values must be among the question's response values")
    return list(dict.fromkeys(fail))


def _insert_template(conn, user: Principal, *, name: str, origin: str, description=None,
                     version_label=None, intro_text=None, scoring_config=None, status="DRAFT",
                     source_template_id=None) -> str:
    tid = str(uuid.uuid4())
    try:
        with conn.begin_nested():
            conn.execute(insert(t("vendor_questionnaire_templates")).values(
                id=tid, tenant_id=user.tenant_id, name=name.strip(), description=description,
                version_label=(version_label or "v1").strip(), intro_text=intro_text,
                scoring_config=scoring_config or {}, origin=origin, status=status,
                source_template_id=source_template_id, created_by_user_id=user.user_id,
                created_at=now_iso(), updated_at=now_iso()))
    except IntegrityError:
        raise HTTPException(409, "a template with that name and version already exists")
    return tid


def _insert_items(conn, tenant_id: str, template_id: str, items: list[dict]) -> int:
    ti = t("vendor_questionnaire_template_items")
    for i, it in enumerate(items):
        conn.execute(insert(ti).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, template_id=template_id,
            section=it.get("section") or None, number=it.get("number") or None,
            text=it["text"][:4000], guidance=it.get("guidance"),
            response_scale=it.get("response_scale") or list(DEFAULT_SCALE),
            fail_values=it.get("fail_values") if it.get("fail_values") is not None else ["no"],
            weight=it.get("weight", 1), is_critical=bool(it.get("is_critical")),
            evidence_requested=bool(it.get("evidence_requested")),
            control_id=it.get("control_id"), sort_order=it.get("sort_order", (i + 1) * 10)))
    return len(items)


def _unique_name(conn, tenant_id: str, base: str, version: str = "v1") -> str:
    vt = t("vendor_questionnaire_templates")
    taken = set(conn.execute(select(vt.c.name).where(vt.c.tenant_id == tenant_id,
                                                     vt.c.version_label == version)).scalars())
    base = base.strip()[:190] or "Imported questionnaire"
    if base not in taken:
        return base
    n = 2
    while f"{base} ({n})" in taken:
        n += 1
    return f"{base} ({n})"


@agg_router.get("/templates")
@_safe("list vendor templates")
def list_templates(user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    vt, ti, vq = (t("vendor_questionnaire_templates"), t("vendor_questionnaire_template_items"),
                  t("vendor_questionnaires"))
    counts = dict(conn.execute(select(ti.c.template_id, func.count()).where(
        ti.c.tenant_id == user.tenant_id).group_by(ti.c.template_id)).all())
    crit = dict(conn.execute(select(ti.c.template_id, func.count()).where(
        ti.c.tenant_id == user.tenant_id, ti.c.is_critical).group_by(ti.c.template_id)).all())
    used = dict(conn.execute(select(vq.c.template_id, func.count()).where(
        vq.c.tenant_id == user.tenant_id, vq.c.template_id.isnot(None)).group_by(vq.c.template_id)).all())
    rows = conn.execute(select(vt).where(vt.c.tenant_id == user.tenant_id)
                        .order_by(vt.c.status, func.lower(vt.c.name), vt.c.version_label)).mappings()
    return [{**dict(r), "item_count": counts.get(r["id"], 0), "critical_count": crit.get(r["id"], 0),
             "used_count": used.get(r["id"], 0)} for r in rows]


@agg_router.post("/templates", status_code=201)
@_safe("create vendor template")
def create_template(body: TemplateIn, user: Principal = Depends(require("third_parties", "edit"))):
    if not body.name.strip():
        raise HTTPException(400, "a template needs a name")
    cfg = _check_config(body.scoring_config)
    with engine.begin() as conn:
        tid = _insert_template(conn, user, name=body.name, origin="MANUAL",
                               description=body.description, version_label=body.version_label,
                               intro_text=body.intro_text, scoring_config=cfg)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.created", entity_type="vendor_template", entity_id=tid,
                 detail={"name": body.name, "origin": "MANUAL"})
    return {"id": tid}


@agg_router.post("/templates/starter")
@_safe("add starter vendor template")
def add_starter(user: Principal = Depends(require("third_parties", "edit"))):
    vt = t("vendor_questionnaire_templates")
    with engine.begin() as conn:
        existing = conn.execute(select(vt.c.id).where(
            vt.c.tenant_id == user.tenant_id, vt.c.name == vendor_catalog.STARTER_NAME,
            vt.c.version_label == vendor_catalog.STARTER_VERSION)).scalar()
        if existing:
            return {"id": existing, "created": False}
        tid = _insert_template(conn, user, name=vendor_catalog.STARTER_NAME, origin="STARTER",
                               version_label=vendor_catalog.STARTER_VERSION,
                               intro_text=vendor_catalog.STARTER_INTRO, status="ACTIVE",
                               description="Built-in baseline: governance, access, data protection, "
                                           "operations, resilience and incident response.")
        n = _insert_items(conn, user.tenant_id, tid, vendor_catalog.starter_items())
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.created", entity_type="vendor_template", entity_id=tid,
                 detail={"name": vendor_catalog.STARTER_NAME, "origin": "STARTER", "items": n})
    return {"id": tid, "created": True}


@agg_router.post("/templates/import", status_code=201)
@_safe("import vendor template")
async def import_template(
    file: UploadFile = File(...),
    name: str | None = Form(None),
    sheet: str | None = Form(None),
    question_col: int | None = Form(None),
    number_col: int | None = Form(None),
    section_col: int | None = Form(None),
    header_row: int | None = Form(None),
    user: Principal = Depends(require("third_parties", "edit")),
):
    from api.rendering.xlsx_io import parse_checklist
    data = await file.read()
    if not data:
        raise HTTPException(400, "the file is empty")
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(413, "the file exceeds 10 MB")
    try:
        meta, rows = parse_checklist(data, sheet or None, question_col, number_col, section_col,
                                     header_row)
    except ValueError as e:
        # parse_checklist's messages are written for the user (column / sheet hints).
        raise HTTPException(400, str(e))
    except Exception as e:  # noqa: BLE001 — a corrupt workbook is the uploader's problem, not a 500
        logger.warning(f"vendor template import could not read {file.filename!r}: {e!r}")
        raise HTTPException(400, "could not read that file — upload an .xlsx or .csv checklist")
    if not rows:
        raise HTTPException(400, "no questions found in that file")
    if len(rows) > 1000:
        raise HTTPException(400, "a template can hold at most 1,000 questions")
    base = (name or "").strip() or (file.filename or "Imported questionnaire").rsplit(".", 1)[0]
    with engine.begin() as conn:
        tname = _unique_name(conn, user.tenant_id, base)
        tid = _insert_template(conn, user, name=tname, origin="IMPORT")
        n = _insert_items(conn, user.tenant_id, tid, [
            {"section": r["section"][:200] or None, "number": r["number"][:40] or None,
             "text": r["text"]} for r in rows])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.created", entity_type="vendor_template", entity_id=tid,
                 detail={"name": tname, "origin": "IMPORT", "items": n, "sheet": meta.get("sheet")})
    return {"id": tid, "name": tname, "items": n, "sheet": meta.get("sheet")}


@agg_router.post("/templates/from-audit/{template_id}", status_code=201)
@_safe("copy audit template")
def copy_from_audit(template_id: str, user: Principal = Depends(require("third_parties", "edit"))):
    _also(user, "audits", "view")
    at, sec, qs = t("templates"), t("template_sections"), t("questions")
    with engine.begin() as conn:
        src = conn.execute(select(at).where(at.c.id == template_id,
                                            at.c.tenant_id == user.tenant_id)).mappings().first()
        if src is None:
            raise HTTPException(404, "audit template not found")
        titles = dict(conn.execute(select(sec.c.id, sec.c.title).where(
            sec.c.tenant_id == user.tenant_id, sec.c.template_id == template_id)).all())
        questions = conn.execute(select(qs).where(qs.c.tenant_id == user.tenant_id,
                                                  qs.c.template_id == template_id)
                                 .order_by(qs.c.sort_order, qs.c.id)).mappings().all()
        if not questions:
            raise HTTPException(400, "that audit template has no questions to copy")
        items = []
        for q in questions:
            scale = list(DEFAULT_SCALE)
            if q["response_scale"]:
                try:
                    parsed = json.loads(q["response_scale"])
                    cand = [str(v).strip().lower() for v in parsed if str(v).strip()]
                    if cand and all(_SCALE_VALUE.match(v) for v in cand) and len(set(cand)) <= 10:
                        scale = list(dict.fromkeys(cand))
                except (ValueError, TypeError):
                    pass
            items.append({"section": (titles.get(q["section_id"]) or "")[:200] or None,
                          "number": (q["number"] or "")[:40] or None, "text": q["text"],
                          "guidance": q["rationale"], "response_scale": scale,
                          "fail_values": ["no"] if "no" in scale else [],
                          "evidence_requested": bool(q["evidence_mandatory"])})
        base = f"{src['bank_name']} — {src['title']}"
        tname = _unique_name(conn, user.tenant_id, base)
        tid = _insert_template(conn, user, name=tname, origin="AUDIT_TEMPLATE",
                               source_template_id=template_id,
                               description=f"Copied from audit template {src['title']}"
                                           f" ({src['version_label'] or 'no version'}).")
        n = _insert_items(conn, user.tenant_id, tid, items)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.created", entity_type="vendor_template", entity_id=tid,
                 detail={"name": tname, "origin": "AUDIT_TEMPLATE", "items": n,
                         "source_template_id": template_id})
    return {"id": tid, "name": tname, "items": n}


@agg_router.get("/templates/{template_id}")
@_safe("vendor template detail")
def template_detail(template_id: str, user: Principal = Depends(require("third_parties", "view")),
                    conn=Depends(get_conn)):
    tpl = _template(conn, user.tenant_id, template_id)
    ti, ctl, vq = t("vendor_questionnaire_template_items"), t("controls"), t("vendor_questionnaires")
    items = [{**dict(r), "weight": float(r["weight"])} for r in conn.execute(
        select(ti, ctl.c.code.label("control_code"))
        .select_from(ti.outerjoin(ctl, and_(ctl.c.id == ti.c.control_id, ctl.c.tenant_id == ti.c.tenant_id)))
        .where(ti.c.tenant_id == user.tenant_id, ti.c.template_id == template_id)
        .order_by(ti.c.sort_order, ti.c.id)).mappings()]
    used = conn.execute(select(func.count()).select_from(vq).where(
        vq.c.tenant_id == user.tenant_id, vq.c.template_id == template_id)).scalar()
    return {**tpl, "items": items, "used_count": used,
            "effective_scoring": vendor_scoring.effective_config(tpl["scoring_config"])}


@agg_router.patch("/templates/{template_id}")
@_safe("update vendor template")
def update_template(template_id: str, body: TemplatePatch,
                    user: Principal = Depends(require("third_parties", "edit"))):
    vals = body.model_dump(exclude_unset=True)
    if not vals:
        raise HTTPException(400, "nothing to update")
    if "scoring_config" in vals:
        vals["scoring_config"] = _check_config(vals["scoring_config"])
    for k in ("name", "version_label"):
        if k in vals:
            if vals[k] is None or not vals[k].strip():
                raise HTTPException(400, f"{k.replace('_', ' ')} cannot be empty")
            vals[k] = vals[k].strip()
    vt = t("vendor_questionnaire_templates")
    with engine.begin() as conn:
        _template(conn, user.tenant_id, template_id)
        try:
            with conn.begin_nested():
                conn.execute(update(vt).where(vt.c.id == template_id, vt.c.tenant_id == user.tenant_id)
                             .values(**vals))
        except IntegrityError:
            raise HTTPException(409, "a template with that name and version already exists")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.updated", entity_type="vendor_template",
                 entity_id=template_id, detail={"fields": sorted(vals)})
    return {"ok": True}


def _set_template_status(template_id: str, user: Principal, status: str) -> dict:
    vt, ti = t("vendor_questionnaire_templates"), t("vendor_questionnaire_template_items")
    with engine.begin() as conn:
        _template(conn, user.tenant_id, template_id)
        if status == "ACTIVE" and not conn.execute(select(ti.c.id).where(
                ti.c.tenant_id == user.tenant_id, ti.c.template_id == template_id)).first():
            raise HTTPException(400, "add at least one question before activating the template")
        conn.execute(update(vt).where(vt.c.id == template_id, vt.c.tenant_id == user.tenant_id)
                     .values(status=status))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action=f"vendor_template.{status.lower()}", entity_type="vendor_template",
                 entity_id=template_id)
    return {"ok": True, "status": status}


@agg_router.post("/templates/{template_id}/activate")
@_safe("activate vendor template")
def activate_template(template_id: str, user: Principal = Depends(require("third_parties", "edit"))):
    return _set_template_status(template_id, user, "ACTIVE")


@agg_router.post("/templates/{template_id}/archive")
@_safe("archive vendor template")
def archive_template(template_id: str, user: Principal = Depends(require("third_parties", "edit"))):
    return _set_template_status(template_id, user, "ARCHIVED")


@agg_router.delete("/templates/{template_id}")
@_safe("delete vendor template")
def delete_template(template_id: str, user: Principal = Depends(require("third_parties", "delete"))):
    vt, vq, vp = t("vendor_questionnaire_templates"), t("vendor_questionnaires"), t("vendor_profiles")
    with engine.begin() as conn:
        tpl = _template(conn, user.tenant_id, template_id)
        if conn.execute(select(vq.c.id).where(vq.c.tenant_id == user.tenant_id,
                                              vq.c.template_id == template_id)).first():
            raise HTTPException(409, "this template has been used for a questionnaire — archive it instead")
        if conn.execute(select(vp.c.third_party_id).where(
                vp.c.tenant_id == user.tenant_id, vp.c.default_template_id == template_id)).first():
            raise HTTPException(409, "a vendor uses this as its default template — change that first")
        conn.execute(delete(vt).where(vt.c.id == template_id, vt.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.deleted", entity_type="vendor_template",
                 entity_id=template_id, detail={"name": tpl["name"]})
    return {"ok": True}


@agg_router.post("/templates/{template_id}/items", status_code=201)
@_safe("add vendor template item")
def add_item(template_id: str, body: ItemIn, user: Principal = Depends(require("third_parties", "edit"))):
    if not body.text.strip():
        raise HTTPException(400, "a question needs its text")
    scale = _scale(body.response_scale)
    fail = _fail_values(scale, body.fail_values)
    ti = t("vendor_questionnaire_template_items")
    with engine.begin() as conn:
        _template(conn, user.tenant_id, template_id)
        _control_must_exist(conn, user.tenant_id, body.control_id)
        top = conn.execute(select(func.max(ti.c.sort_order)).where(
            ti.c.tenant_id == user.tenant_id, ti.c.template_id == template_id)).scalar() or 0
        iid = str(uuid.uuid4())
        conn.execute(insert(ti).values(
            id=iid, tenant_id=user.tenant_id, template_id=template_id,
            section=(body.section or "").strip() or None, number=(body.number or "").strip() or None,
            text=body.text.strip(), guidance=(body.guidance or "").strip() or None,
            response_scale=scale, fail_values=fail, weight=body.weight,
            is_critical=body.is_critical, evidence_requested=body.evidence_requested,
            control_id=body.control_id or None, sort_order=top + 10))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.item_added", entity_type="vendor_template",
                 entity_id=template_id, detail={"item_id": iid})
    return {"id": iid}


@agg_router.patch("/templates/{template_id}/items/{item_id}")
@_safe("update vendor template item")
def update_item(template_id: str, item_id: str, body: ItemPatch,
                user: Principal = Depends(require("third_parties", "edit"))):
    vals = body.model_dump(exclude_unset=True)
    if not vals:
        raise HTTPException(400, "nothing to update")
    ti = t("vendor_questionnaire_template_items")
    with engine.begin() as conn:
        _template(conn, user.tenant_id, template_id)
        cur = _item(conn, user.tenant_id, template_id, item_id)
        if "text" in vals:
            if not (vals["text"] or "").strip():
                raise HTTPException(400, "a question needs its text")
            vals["text"] = vals["text"].strip()
        for k in ("weight", "is_critical", "evidence_requested"):
            if k in vals and vals[k] is None:
                raise HTTPException(400, f"{k.replace('_', ' ')} cannot be empty")
        for k in ("section", "number", "guidance", "control_id"):
            if k in vals:
                vals[k] = (vals[k] or "").strip() or None
        if "control_id" in vals:
            _control_must_exist(conn, user.tenant_id, vals["control_id"])
        scale = _scale(vals["response_scale"]) if "response_scale" in vals else list(cur["response_scale"])
        if "response_scale" in vals:
            vals["response_scale"] = scale
        if "fail_values" in vals or "response_scale" in vals:
            fail = vals.get("fail_values", None) if "fail_values" in vals else \
                [f for f in cur["fail_values"] if f in scale]
            vals["fail_values"] = _fail_values(scale, fail if fail is not None else [])
        conn.execute(update(ti).where(ti.c.id == item_id, ti.c.tenant_id == user.tenant_id).values(**vals))
    return {"ok": True}


@agg_router.delete("/templates/{template_id}/items/{item_id}")
@_safe("delete vendor template item")
def delete_item(template_id: str, item_id: str, user: Principal = Depends(require("third_parties", "edit"))):
    ti = t("vendor_questionnaire_template_items")
    with engine.begin() as conn:
        _template(conn, user.tenant_id, template_id)
        _item(conn, user.tenant_id, template_id, item_id)
        conn.execute(delete(ti).where(ti.c.id == item_id, ti.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_template.item_deleted", entity_type="vendor_template",
                 entity_id=template_id, detail={"item_id": item_id})
    return {"ok": True}


@agg_router.put("/templates/{template_id}/items/order")
@_safe("reorder vendor template items")
def reorder_items(template_id: str, body: OrderIn, user: Principal = Depends(require("third_parties", "edit"))):
    ti = t("vendor_questionnaire_template_items")
    with engine.begin() as conn:
        _template(conn, user.tenant_id, template_id)
        ids = set(conn.execute(select(ti.c.id).where(ti.c.tenant_id == user.tenant_id,
                                                     ti.c.template_id == template_id)).scalars())
        if set(body.item_ids) != ids or len(body.item_ids) != len(ids):
            raise HTTPException(400, "send every question of this template exactly once")
        for i, iid in enumerate(body.item_ids):
            conn.execute(update(ti).where(ti.c.id == iid, ti.c.tenant_id == user.tenant_id)
                         .values(sort_order=(i + 1) * 10))
    return {"ok": True}


# ── vendor profiles (tier) ──────────────────────────────────────────────────────────────

class ProfileIn(StrictModel):
    tier_override: int | None = Field(None, ge=1, le=3)
    override_reason: str | None = Field(None, max_length=2000)
    reassess_months_override: int | None = Field(None, ge=1, le=60)
    default_template_id: str | None = None


def _latest_assessments(conn, tenant_id: str) -> dict[str, dict]:
    """Per vendor: the latest decided assessment (outcome set)."""
    asm = t("third_party_assessments")
    out: dict[str, dict] = {}
    for r in conn.execute(select(asm).where(asm.c.tenant_id == tenant_id, asm.c.outcome.isnot(None))
                          .order_by(asm.c.assessed_at.desc().nullslast(),
                                    asm.c.expires_at.desc().nullslast(), asm.c.created_at.desc())).mappings():
        out.setdefault(r["third_party_id"], dict(r))
    return out


def _ratings_by_vendor(conn, tenant_id: str) -> dict[str, dict]:
    asm = t("third_party_assessments")
    out: dict[str, dict] = {}
    for r in conn.execute(select(asm.c.third_party_id, asm.c.data_sensitivity, asm.c.business_impact)
                          .where(asm.c.tenant_id == tenant_id,
                                 (asm.c.data_sensitivity.isnot(None)) | (asm.c.business_impact.isnot(None)))
                          .order_by(asm.c.assessed_at.desc().nullslast(), asm.c.created_at.desc())).mappings():
        out.setdefault(r["third_party_id"], {"data_sensitivity": r["data_sensitivity"],
                                             "business_impact": r["business_impact"]})
    return out


def _profiles(conn, tenant_id: str, tp_ids: list[str] | None = None) -> list[dict]:
    tp, vp, vq = t("third_parties"), t("vendor_profiles"), t("vendor_questionnaires")
    stmt = select(tp).where(tp.c.tenant_id == tenant_id)
    if tp_ids is not None:
        stmt = stmt.where(tp.c.id.in_(tp_ids or [""]))
    else:
        stmt = stmt.where(tp.c.status == "ACTIVE")
    vendors = [dict(r) for r in conn.execute(stmt.order_by(func.lower(tp.c.name))).mappings()]
    profiles = {r["third_party_id"]: dict(r) for r in conn.execute(
        select(vp).where(vp.c.tenant_id == tenant_id)).mappings()}
    ratings = _ratings_by_vendor(conn, tenant_id)
    latest = _latest_assessments(conn, tenant_id)
    open_q: dict[str, dict] = {}
    for r in conn.execute(select(vq.c.id, vq.c.third_party_id, vq.c.status, vq.c.expires_at,
                                 vq.c.token_hash, vq.c.token_revoked_at)
                          .where(vq.c.tenant_id == tenant_id, vq.c.status.in_(OPEN_STATUSES))
                          .order_by(vq.c.created_at.desc())).mappings():
        open_q.setdefault(r["third_party_id"], {"id": r["id"], "status": r["status"],
                                                "link_state": va.link_state(dict(r))})
    today = today_iso()
    out = []
    for v in vendors:
        prof = va.profile_for(conn, tenant_id, v, ratings.get(v["id"], {}), profiles.get(v["id"]))
        last = latest.get(v["id"])
        exp = (last or {}).get("expires_at")
        if not last:
            due = "never_assessed"
        elif not exp:
            due = "no_expiry"
        elif exp[:10] < today:
            due = "overdue"
        elif exp[:10] <= va.add_days(today, 60):
            due = "due_soon"
        else:
            due = "current"
        out.append({"third_party_id": v["id"], "name": v["name"], "criticality": v["criticality"],
                    "status": v["status"], "security_owner_person_id": v["security_owner_person_id"],
                    **prof,
                    "latest_assessment": ({k: last[k] for k in ("id", "assessed_at", "expires_at",
                                                                "outcome")} if last else None),
                    "reassessment": due, "open_questionnaire": open_q.get(v["id"])})
    return out


@agg_router.get("/profiles")
@_safe("list vendor profiles")
def list_profiles(tier: int | None = Query(None, ge=1, le=3),
                  user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    rows = _profiles(conn, user.tenant_id)
    return [r for r in rows if tier is None or r["tier"] == tier]


@router.get("/third-parties/{tp_id}/vendor-profile")
@_safe("vendor profile")
def get_profile(tp_id: str, user: Principal = Depends(require("third_parties", "view")),
                conn=Depends(get_conn)):
    _vendor(conn, user.tenant_id, tp_id)
    return _profiles(conn, user.tenant_id, [tp_id])[0]


@router.put("/third-parties/{tp_id}/vendor-profile")
@_safe("set vendor profile")
def put_profile(tp_id: str, body: ProfileIn, user: Principal = Depends(require("third_parties", "edit"))):
    reason = (body.override_reason or "").strip() or None
    if body.tier_override is not None and not reason:
        raise HTTPException(400, "say why the tier is overridden")
    vp = t("vendor_profiles")
    with engine.begin() as conn:
        _vendor(conn, user.tenant_id, tp_id)
        if body.default_template_id:
            tpl = _template(conn, user.tenant_id, body.default_template_id)
            if tpl["status"] == "ARCHIVED":
                raise HTTPException(400, "an archived template cannot be a vendor's default")
        vals = {"tier_override": body.tier_override,
                "override_reason": reason if body.tier_override is not None else None,
                "reassess_months_override": body.reassess_months_override,
                "default_template_id": body.default_template_id or None,
                "updated_by_user_id": user.user_id, "updated_at": now_iso()}
        from sqlalchemy.dialects.postgresql import insert as pg_insert
        conn.execute(pg_insert(vp).values(third_party_id=tp_id, tenant_id=user.tenant_id, **vals)
                     .on_conflict_do_update(index_elements=["third_party_id"], set_=vals))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_profile.updated", entity_type="third_party", entity_id=tp_id,
                 detail={"tier_override": body.tier_override,
                         "reassess_months_override": body.reassess_months_override})
    return {"ok": True}


# ── questionnaires: start and send ──────────────────────────────────────────────────────

class StartIn(StrictModel):
    template_id: str | None = None
    respondent_name: str | None = Field(None, max_length=200)
    respondent_email: str | None = Field(None, max_length=254)
    expires_in_days: int | None = None
    send: bool = False


class SendIn(StrictModel):
    expires_in_days: int | None = None
    respondent_name: str | None = Field(None, max_length=200)
    respondent_email: str | None = Field(None, max_length=254)


def _send(conn, user: Principal, q: dict, vendor: dict, days: int) -> dict:
    email_on = mailer.is_configured()
    org = _org_name(conn, user.tenant_id)
    token, expires, delivery = va.issue_token(conn, user.tenant_id, q, days, vendor_name=vendor["name"],
                                              org_name=org, email_on=email_on)
    link = va.vendor_link(user.tenant_id, token)
    if delivery == "EMAIL":
        email_outbox.enqueue(
            conn, tenant_id=user.tenant_id, recipient=q["respondent_email"],
            subject=f"{org}: security questionnaire for {vendor['name']}",
            body=(f"Hello {q.get('respondent_name') or ''},\n\n{org} asks you to complete a security "
                  f"questionnaire for {vendor['name']}. Open this link (valid until "
                  f"{expires[:10]}) — no account is needed:\n\n{link}\n"),
            template="vendor_questionnaire", dedupe_key=f"vq:{q['id']}:{q['send_count'] + 1}",
            entity_type="vendor_questionnaire", entity_id=q["id"])
    return {"link": link, "expires_at": expires, "delivery": delivery, "email_enabled": email_on}


def _start(user: Principal, tp_id: str, body: StartIn, assessment_id: str | None) -> dict:
    email = _check_email(body.respondent_email)
    days = _link_days(body.expires_in_days)
    asm, vq = t("third_party_assessments"), t("vendor_questionnaires")
    with engine.begin() as conn:
        vendor = _vendor(conn, user.tenant_id, tp_id)
        template_id = body.template_id or va.profile_for(conn, user.tenant_id, vendor)["default_template_id"]
        if not template_id:
            raise HTTPException(400, "pick a questionnaire template")
        tpl = _template(conn, user.tenant_id, template_id)
        if tpl["status"] == "ARCHIVED":
            raise HTTPException(400, "that template is archived")
        if assessment_id:
            row = conn.execute(select(asm.c.id).where(
                asm.c.id == assessment_id, asm.c.third_party_id == tp_id,
                asm.c.tenant_id == user.tenant_id).with_for_update()).first()
            if row is None:
                raise HTTPException(404, "assessment not found")
            if conn.execute(select(vq.c.id).where(
                    vq.c.tenant_id == user.tenant_id, vq.c.third_party_assessment_id == assessment_id,
                    vq.c.status.in_(OPEN_STATUSES))).first():
                raise HTTPException(409, "this assessment already has an open questionnaire")
        else:
            assessment_id, now = str(uuid.uuid4()), now_iso()
            conn.execute(insert(asm).values(id=assessment_id, tenant_id=user.tenant_id,
                                            third_party_id=tp_id, created_at=now, updated_at=now))
        qid, now = str(uuid.uuid4()), now_iso()
        try:
            with conn.begin_nested():
                conn.execute(insert(vq).values(
                    id=qid, tenant_id=user.tenant_id, third_party_id=tp_id,
                    third_party_assessment_id=assessment_id, template_id=template_id,
                    template_name=tpl["name"] + (f" ({tpl['version_label']})" if tpl["version_label"] else ""),
                    scoring_config=vendor_scoring.effective_config(tpl["scoring_config"]),
                    status="DRAFT", respondent_name=(body.respondent_name or "").strip() or None,
                    respondent_email=email, created_by_user_id=user.user_id,
                    created_at=now, updated_at=now))
        except IntegrityError:
            raise HTTPException(409, "this assessment already has an open questionnaire")
        n = va.snapshot_answers(conn, user.tenant_id, qid, template_id)
        if n == 0:
            raise HTTPException(400, "that template has no questions")
        sent = None
        if body.send:
            sent = _send(conn, user, _questionnaire(conn, user.tenant_id, qid), vendor, days)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.created", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"third_party_id": tp_id, "template_id": template_id,
                                        "assessment_id": assessment_id, "questions": n})
    if sent:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="vendor_questionnaire.sent", entity_type="vendor_questionnaire",
                     entity_id=qid, detail={"delivery": sent["delivery"], "expires_at": sent["expires_at"]})
    return {"id": qid, "third_party_assessment_id": assessment_id, "questions": n, **(sent or {})}


@router.post("/third-parties/{tp_id}/questionnaires", status_code=201)
@_safe("start vendor questionnaire")
def start_questionnaire(tp_id: str, body: StartIn, user: Principal = Depends(require("third_parties", "edit"))):
    return _start(user, tp_id, body, None)


@router.post("/third-parties/{tp_id}/assessments/{assessment_id}/questionnaire", status_code=201)
@_safe("start questionnaire on assessment")
def start_on_assessment(tp_id: str, assessment_id: str, body: StartIn,
                        user: Principal = Depends(require("third_parties", "edit"))):
    return _start(user, tp_id, body, assessment_id)


# ── questionnaires: list, detail, lifecycle ─────────────────────────────────────────────

@agg_router.get("/questionnaires")
@_safe("list vendor questionnaires")
def list_questionnaires(status: str | None = Query(None, description="comma-separated; `open` = DRAFT,SENT,SUBMITTED"),
                        third_party_id: str | None = Query(None),
                        tier: int | None = Query(None, ge=1, le=3),
                        user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    vq, tp, asm, ans = (t("vendor_questionnaires"), t("third_parties"), t("third_party_assessments"),
                        t("vendor_questionnaire_answers"))
    stmt = (select(vq, tp.c.name.label("third_party_name"), asm.c.outcome, asm.c.assessed_at,
                   asm.c.expires_at.label("assessment_expires_at"))
            .select_from(vq.join(tp, and_(tp.c.id == vq.c.third_party_id, tp.c.tenant_id == vq.c.tenant_id))
                         .join(asm, and_(asm.c.id == vq.c.third_party_assessment_id,
                                         asm.c.tenant_id == vq.c.tenant_id)))
            .where(vq.c.tenant_id == user.tenant_id))
    wanted = [s.strip().upper() for s in (status or "").split(",") if s.strip()]
    if wanted:
        expanded: set[str] = set()
        for s in wanted:
            if s == "OPEN":
                expanded |= set(OPEN_STATUSES)
            elif s in ("DRAFT", "SENT", "SUBMITTED", "REVIEWED", "CANCELLED"):
                expanded.add(s)
            else:
                raise HTTPException(400, "status must be DRAFT, SENT, SUBMITTED, REVIEWED, CANCELLED or open")
        stmt = stmt.where(vq.c.status.in_(sorted(expanded)))
    if third_party_id:
        stmt = stmt.where(vq.c.third_party_id == third_party_id)
    rows = [dict(r) for r in conn.execute(stmt.order_by(vq.c.created_at.desc()).limit(2000)).mappings()]
    ids = [r["id"] for r in rows] or [""]
    totals = dict(conn.execute(select(ans.c.questionnaire_id, func.count()).where(
        ans.c.tenant_id == user.tenant_id, ans.c.questionnaire_id.in_(ids)).group_by(ans.c.questionnaire_id)).all())
    answered = dict(conn.execute(select(ans.c.questionnaire_id, func.count()).where(
        ans.c.tenant_id == user.tenant_id, ans.c.questionnaire_id.in_(ids), ans.c.value.isnot(None))
        .group_by(ans.c.questionnaire_id)).all())
    tiers = {p["third_party_id"]: p["tier"] for p in _profiles(
        conn, user.tenant_id, list({r["third_party_id"] for r in rows}))}
    out = []
    for r in rows:
        r = _public(r)
        r["tier"] = tiers.get(r["third_party_id"])
        r["total"] = totals.get(r["id"], 0)
        r["answered"] = answered.get(r["id"], 0)
        if tier is None or r["tier"] == tier:
            out.append(r)
    return out


@agg_router.get("/questionnaires/{qid}")
@_safe("vendor questionnaire detail")
def questionnaire_detail(qid: str, user: Principal = Depends(require("third_parties", "view")),
                         conn=Depends(get_conn)):
    q = _questionnaire(conn, user.tenant_id, qid)
    vendor = _vendor(conn, user.tenant_id, q["third_party_id"])
    asm, ppl = t("third_party_assessments"), t("people")
    assessment = dict(conn.execute(select(asm).where(
        asm.c.id == q["third_party_assessment_id"], asm.c.tenant_id == user.tenant_id)).mappings().first())
    answers = va.answers_of(conn, user.tenant_id, qid)
    files = va.list_files(conn, user.tenant_id, qid)
    f, link, vat, tk = (t("findings"), t("vendor_questionnaire_findings"), t("vendor_assessment_tasks"),
                        t("tasks"))
    findings = [dict(r) for r in conn.execute(
        select(link.c.answer_id, f.c.id, f.c.reference, f.c.title, f.c.status)
        .join(f, and_(f.c.id == link.c.finding_id, f.c.tenant_id == link.c.tenant_id))
        .where(link.c.tenant_id == user.tenant_id, link.c.questionnaire_id == qid)).mappings()]
    tasks = [dict(r) for r in conn.execute(
        select(vat.c.answer_id, vat.c.kind, tk.c.id, tk.c.title, tk.c.status, tk.c.next_due_at)
        .join(tk, and_(tk.c.id == vat.c.task_id, tk.c.tenant_id == vat.c.tenant_id))
        .where(vat.c.tenant_id == user.tenant_id,
               vat.c.answer_id.in_([a["id"] for a in answers] or [""]))).mappings()]
    owner = conn.execute(select(ppl.c.full_name).where(
        ppl.c.id == vendor["security_owner_person_id"], ppl.c.tenant_id == user.tenant_id)).scalar() \
        if vendor["security_owner_person_id"] else None
    prof = va.profile_for(conn, user.tenant_id, vendor)
    return {**_public(q), "answers": answers, "files": files, "findings": findings, "tasks": tasks,
            "assessment": assessment,
            "vendor": {"id": vendor["id"], "name": vendor["name"], "criticality": vendor["criticality"],
                       "security_owner_person_id": vendor["security_owner_person_id"],
                       "security_owner_name": owner},
            "profile": prof, "default_expires_at": va.default_expiry(prof["reassess_months"]),
            "score": vendor_scoring.evaluate_weighted(answers, q["scoring_config"]),
            "email_enabled": mailer.is_configured()}


@agg_router.post("/questionnaires/{qid}/send")
@_safe("send vendor questionnaire")
def send_questionnaire(qid: str, body: SendIn | None = None,
                       user: Principal = Depends(require("third_parties", "edit"))):
    body = body or SendIn()
    days = _link_days(body.expires_in_days)
    vq = t("vendor_questionnaires")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] not in ("DRAFT", "SENT"):
            raise HTTPException(409, f"a {q['status'].lower()} questionnaire cannot be sent")
        changes = {}
        if body.respondent_name is not None:
            changes["respondent_name"] = body.respondent_name.strip() or None
        if body.respondent_email is not None:
            changes["respondent_email"] = _check_email(body.respondent_email)
        if changes:
            conn.execute(update(vq).where(vq.c.id == qid, vq.c.tenant_id == user.tenant_id).values(**changes))
            q.update(changes)
        vendor = _vendor(conn, user.tenant_id, q["third_party_id"])
        rotated = bool(q["token_hash"])
        sent = _send(conn, user, q, vendor, days)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.rotated" if rotated else "vendor_questionnaire.sent",
                 entity_type="vendor_questionnaire", entity_id=qid,
                 detail={"delivery": sent["delivery"], "expires_at": sent["expires_at"]})
    return sent


@agg_router.post("/questionnaires/{qid}/revoke")
@_safe("revoke vendor link")
def revoke_link(qid: str, user: Principal = Depends(require("third_parties", "edit"))):
    vq = t("vendor_questionnaires")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] != "SENT" or q["token_revoked_at"]:
            raise HTTPException(409, "there is no live link to revoke")
        conn.execute(update(vq).where(vq.c.id == qid, vq.c.tenant_id == user.tenant_id)
                     .values(token_revoked_at=now_iso()))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.revoked", entity_type="vendor_questionnaire", entity_id=qid)
    return {"ok": True}


@agg_router.post("/questionnaires/{qid}/reopen")
@_safe("reopen vendor questionnaire")
def reopen(qid: str, body: SendIn | None = None, user: Principal = Depends(require("third_parties", "edit"))):
    body = body or SendIn()
    days = _link_days(body.expires_in_days)
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] != "SUBMITTED":
            raise HTTPException(409, "only a submitted questionnaire can be reopened")
        vendor = _vendor(conn, user.tenant_id, q["third_party_id"])
        sent = _send(conn, user, q, vendor, days)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.reopened", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"expires_at": sent["expires_at"]})
    return sent


class StaffAnswer(StrictModel):
    answer_id: str
    value: str | None = None
    comment: str | None = Field(None, max_length=4000)
    answer_library_entry_id: str | None = None


class StaffAnswersIn(StrictModel):
    answers: list[StaffAnswer] = Field(max_length=500)


@agg_router.put("/questionnaires/{qid}/answers")
@_safe("staff vendor answers")
def staff_answers(qid: str, body: StaffAnswersIn, user: Principal = Depends(require("third_parties", "edit"))):
    ans, ale = t("vendor_questionnaire_answers"), t("answer_library_entries")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] in ("REVIEWED", "CANCELLED"):
            raise HTTPException(409, f"a {q['status'].lower()} questionnaire cannot be edited")
        scales = {r.id: list(r.response_scale) for r in conn.execute(
            select(ans.c.id, ans.c.response_scale).where(ans.c.tenant_id == user.tenant_id,
                                                         ans.c.questionnaire_id == qid))}
        now = now_iso()
        for a in body.answers:
            if a.answer_id not in scales:
                raise HTTPException(400, "an answer does not belong to this questionnaire")
            if a.value is not None and a.value not in scales[a.answer_id]:
                raise HTTPException(400, f"{a.value!r} is not one of this question's responses")
            if a.answer_library_entry_id and conn.execute(select(ale.c.id).where(
                    ale.c.id == a.answer_library_entry_id, ale.c.tenant_id == user.tenant_id)).first() is None:
                raise HTTPException(400, "answer library entry not found in this organisation")
            conn.execute(update(ans).where(ans.c.id == a.answer_id, ans.c.tenant_id == user.tenant_id).values(
                value=a.value, comment=(a.comment or "").strip() or None, answered_by="STAFF",
                answered_by_user_id=user.user_id, answered_at=now,
                answer_library_entry_id=a.answer_library_entry_id or None))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.staff_answered", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"answers": len(body.answers)})
    return {"ok": True, "saved": len(body.answers)}


@agg_router.post("/questionnaires/{qid}/mark-submitted")
@_safe("mark vendor questionnaire submitted")
def mark_submitted(qid: str, user: Principal = Depends(require("third_parties", "edit"))):
    vq = t("vendor_questionnaires")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] not in ("DRAFT", "SENT"):
            raise HTTPException(409, f"a {q['status'].lower()} questionnaire cannot be marked submitted")
        missing = va.unanswered_numbers(conn, user.tenant_id, qid)
        if missing:
            raise HTTPException(400, "answer every question first (use N/A where it does not apply): "
                                     + ", ".join(missing[:30]) + ("…" if len(missing) > 30 else ""))
        now = now_iso()
        conn.execute(update(vq).where(vq.c.id == qid, vq.c.tenant_id == user.tenant_id).values(
            status="SUBMITTED", submitted_at=now, submitter_name=(user.get("full_name") or "staff")[:200],
            token_revoked_at=now if q["token_hash"] and not q["token_revoked_at"] else q["token_revoked_at"]))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.marked_submitted", entity_type="vendor_questionnaire", entity_id=qid)
    return {"ok": True}


class ReviewIn(StrictModel):
    review_status: str
    reviewer_note: str | None = Field(None, max_length=4000)


@agg_router.patch("/questionnaires/{qid}/answers/{answer_id}/review")
@_safe("review vendor answer")
def review_answer(qid: str, answer_id: str, body: ReviewIn,
                  user: Principal = Depends(require("third_parties", "edit"))):
    if body.review_status not in REVIEW_STATUSES:
        raise HTTPException(400, f"review_status must be one of {', '.join(REVIEW_STATUSES)}")
    ans = t("vendor_questionnaire_answers")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid)
        if q["status"] in ("REVIEWED", "CANCELLED"):
            raise HTTPException(409, f"a {q['status'].lower()} questionnaire cannot be reviewed again")
        done = conn.execute(update(ans).where(
            ans.c.id == answer_id, ans.c.questionnaire_id == qid, ans.c.tenant_id == user.tenant_id
        ).values(review_status=body.review_status,
                 reviewer_note=(body.reviewer_note or "").strip() or None).returning(ans.c.id)).scalar()
        if done is None:
            raise HTTPException(404, "answer not found")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.item_reviewed", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"answer_id": answer_id, "review_status": body.review_status})
    return {"ok": True}


@agg_router.get("/questionnaires/{qid}/score")
@_safe("vendor questionnaire score")
def score(qid: str, user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    q = _questionnaire(conn, user.tenant_id, qid)
    answers = va.answers_of(conn, user.tenant_id, qid)
    res = vendor_scoring.evaluate_weighted(answers, q["scoring_config"])
    failed = set(res["failed_answer_ids"])
    res["failed_items"] = [{"id": a["id"], "number": a["number"], "text": a["text"], "value": a["value"],
                            "is_critical": a["is_critical"], "review_status": a["review_status"]}
                           for a in answers if a["id"] in failed]
    return res


# ── files ───────────────────────────────────────────────────────────────────────────────

@agg_router.post("/questionnaires/{qid}/files", status_code=201)
@_safe("staff vendor upload")
async def staff_upload(qid: str, file: UploadFile = File(...), answer_id: str | None = Form(None),
                       user: Principal = Depends(require("third_parties", "edit"))):
    data = await file.read(va.MAX_FILE_BYTES + 1)
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] in ("REVIEWED", "CANCELLED"):
            raise HTTPException(409, f"a {q['status'].lower()} questionnaire cannot take new files")
        try:
            out = va.store_file(conn, user.tenant_id, qid, data, file.filename or "upload",
                                uploaded_by="STAFF", answer_id=answer_id or None,
                                member_id=_member_id(conn, user))
        except ValueError as e:
            raise HTTPException(413 if "10 MB" in str(e) else 400, str(e))
        except LookupError as e:
            raise HTTPException(400, str(e))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.file_uploaded", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"name": out["name"], "sha256": out["sha256"], "by": "STAFF"})
    return out


def _attachment(conn, tenant_id: str, qid: str, link_id: str) -> dict:
    vqf, files = t("vendor_questionnaire_files"), t("files")
    row = conn.execute(
        select(vqf, files.c.storage_key, files.c.original_name, files.c.mime_type)
        .join(files, and_(files.c.id == vqf.c.file_id, files.c.tenant_id == vqf.c.tenant_id))
        .where(vqf.c.id == link_id, vqf.c.questionnaire_id == qid, vqf.c.tenant_id == tenant_id,
               files.c.purpose == "VENDOR_UPLOAD")).mappings().first()
    if row is None:
        raise HTTPException(404, "file not found")
    return dict(row)


@agg_router.get("/questionnaires/{qid}/files/{file_id}")
@_safe("download vendor file")
def download_file(qid: str, file_id: str, user: Principal = Depends(require("third_parties", "view")),
                  conn=Depends(get_conn)):
    _questionnaire(conn, user.tenant_id, qid)
    row = _attachment(conn, user.tenant_id, qid, file_id)
    path = storage.path_for(row["storage_key"])
    if not path.exists():
        raise HTTPException(410, "file missing from vault")
    return FileResponse(path, media_type=row["mime_type"] or "application/octet-stream",
                        headers={"Content-Disposition": attachment(row["original_name"] or "attachment"),
                                 "X-Content-Type-Options": "nosniff"})


@agg_router.post("/questionnaires/{qid}/files/{file_id}/promote", status_code=201)
@_safe("promote vendor file to evidence")
def promote_file(qid: str, file_id: str, user: Principal = Depends(require("third_parties", "edit"))):
    _also(user, "evidence", "add")
    vqf = t("vendor_questionnaire_files")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid)
        row = _attachment(conn, user.tenant_id, qid, file_id)
        if row["evidence_id"]:
            raise HTTPException(409, "this file is already in the evidence vault")
        path = storage.path_for(row["storage_key"])
        if not path.exists():
            raise HTTPException(410, "file missing from vault")
        vendor = _vendor(conn, user.tenant_id, q["third_party_id"])
        ev_id = va.file_as_evidence(conn, user.tenant_id, path.read_bytes(), row["original_name"],
                                    row["mime_type"], title=f"{vendor['name']} — {row['original_name']}",
                                    member_id=_member_id(conn, user))
        conn.execute(update(vqf).where(vqf.c.id == file_id, vqf.c.tenant_id == user.tenant_id)
                     .values(evidence_id=ev_id))
        webhooks.emit(conn, tenant_id=user.tenant_id, event_type="evidence.uploaded",
                      data={"evidence_id": ev_id, "title": f"{vendor['name']} — {row['original_name']}",
                            "evidence_type": "Report", "valid_until": None})
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.file_promoted", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"file_id": file_id, "evidence_id": ev_id})
    return {"evidence_id": ev_id}


# ── decide ──────────────────────────────────────────────────────────────────────────────

class DecideIn(StrictModel):
    outcome: str
    expires_at: IsoDate = None
    data_sensitivity: str | None = None
    business_impact: str | None = None
    notes: str | None = Field(None, max_length=8000)
    file_pdf_as_evidence: bool = True
    open_findings: bool = True
    create_tasks: bool = True
    finding_due_days: int = Field(30, ge=1, le=365)


@agg_router.post("/questionnaires/{qid}/decide")
@_safe("decide vendor questionnaire")
def decide(qid: str, body: DecideIn, user: Principal = Depends(require("third_parties", "edit"))):
    if body.outcome not in ASSESS_OUTCOME:
        raise HTTPException(400, f"outcome must be one of {', '.join(sorted(ASSESS_OUTCOME))}")
    if body.data_sensitivity and body.data_sensitivity not in SENSITIVITY:
        raise HTTPException(400, f"data_sensitivity must be one of {', '.join(sorted(SENSITIVITY))}")
    if body.business_impact and body.business_impact not in IMPACT:
        raise HTTPException(400, f"business_impact must be one of {', '.join(sorted(IMPACT))}")
    if body.expires_at and body.expires_at[:10] <= today_iso():
        raise HTTPException(400, "the expiry must be after today")
    asm, vq, ans = t("third_party_assessments"), t("vendor_questionnaires"), t("vendor_questionnaire_answers")
    warnings: list[str] = []
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] != "SUBMITTED":
            raise HTTPException(409, "only a submitted questionnaire can be decided")
        vendor = _vendor(conn, user.tenant_id, q["third_party_id"])
        answers = va.answers_of(conn, user.tenant_id, qid)
        for a in answers:
            a["is_failed"] = vendor_scoring.is_failed(a)
            conn.execute(update(ans).where(ans.c.id == a["id"], ans.c.tenant_id == user.tenant_id)
                         .values(is_failed=a["is_failed"]))
        res = vendor_scoring.evaluate_weighted(answers, q["scoring_config"])
        current = dict(conn.execute(select(asm).where(
            asm.c.id == q["third_party_assessment_id"], asm.c.tenant_id == user.tenant_id)).mappings().first())
        sensitivity = body.data_sensitivity or current["data_sensitivity"]
        impact = body.business_impact or current["business_impact"]
        prof = va.profile_for(conn, user.tenant_id, vendor,
                              {"data_sensitivity": sensitivity, "business_impact": impact})
        expires = body.expires_at[:10] if body.expires_at else va.default_expiry(prof["reassess_months"])
        evidence_id = current["evidence_id"]
        if body.file_pdf_as_evidence:
            if _can(user, "evidence", "add"):
                evidence_id = va.file_pdf_as_evidence(conn, user.tenant_id, {**q, "status": "REVIEWED"},
                                                      vendor, answers, _member_id(conn, user), res)
            else:
                warnings.append("The questionnaire PDF was not filed as evidence: that needs "
                                "permission to add evidence.")
        now, today = now_iso(), today_iso()
        conn.execute(update(asm).where(asm.c.id == q["third_party_assessment_id"],
                                       asm.c.tenant_id == user.tenant_id).values(
            assessed_at=today, expires_at=expires, outcome=body.outcome, data_sensitivity=sensitivity,
            business_impact=impact, notes=(body.notes or "").strip() or current["notes"],
            evidence_id=evidence_id, updated_at=now))
        failed = [a for a in answers if a["is_failed"]]
        findings = (va.open_findings(conn, user.tenant_id, q, vendor,
                                     [a for a in failed if a["is_critical"]], body.finding_due_days)
                    if body.open_findings else [])
        tasks = (va.remediation_tasks(conn, user.tenant_id, q, vendor,
                                      [a for a in failed if not a["is_critical"]], body.finding_due_days)
                 if body.create_tasks and body.outcome == "PASS_WITH_ACTIONS" else [])
        conn.execute(update(vq).where(vq.c.id == qid, vq.c.tenant_id == user.tenant_id).values(
            status="REVIEWED", reviewed_at=now, reviewed_by_user_id=user.user_id,
            review_notes=(body.notes or "").strip() or None, score_pct=res["score_pct"],
            verdict=res["verdict"], failed_item_count=res["failed_count"],
            token_revoked_at=q["token_revoked_at"] or (now if q["token_hash"] else None)))
        webhooks.emit(conn, tenant_id=user.tenant_id, event_type="vendor_assessment.reviewed", data={
            "questionnaire_id": qid, "third_party_id": vendor["id"],
            "third_party_assessment_id": q["third_party_assessment_id"], "outcome": body.outcome,
            "expires_at": expires, "score_pct": res["score_pct"],
            "findings_opened": len(findings), "tasks_created": len(tasks)})
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.decided", entity_type="vendor_questionnaire", entity_id=qid,
                 detail={"outcome": body.outcome, "expires_at": expires, "score_pct": res["score_pct"],
                         "assessment_id": q["third_party_assessment_id"], "evidence_id": evidence_id,
                         "findings": [f["reference"] for f in findings], "tasks": len(tasks)})
    return {"ok": True, "third_party_assessment_id": q["third_party_assessment_id"], "outcome": body.outcome,
            "expires_at": expires, "evidence_id": evidence_id, "score_pct": res["score_pct"],
            "findings": findings, "tasks": tasks, "warnings": warnings}


# ── exports, cancel, delete, summary ────────────────────────────────────────────────────

def _export_bits(conn, tenant_id: str, qid: str):
    q = _questionnaire(conn, tenant_id, qid)
    vendor = _vendor(conn, tenant_id, q["third_party_id"])
    answers = va.answers_of(conn, tenant_id, qid)
    return q, vendor, answers


def _export_name(vendor: dict, ext: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", vendor["name"]).strip("-").lower() or "vendor"
    return f"vendor-questionnaire-{slug}-{today_iso()}.{ext}"


@agg_router.get("/questionnaires/{qid}/export.pdf")
@_safe("export vendor questionnaire pdf")
def export_pdf(qid: str, user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    from api.rendering import branding, render
    q, vendor, answers = _export_bits(conn, user.tenant_id, qid)
    res = vendor_scoring.evaluate_weighted(answers, q["scoring_config"])
    lh = branding.letterhead(conn, user.tenant_id)
    pdf, _engine = render.render_pdf(
        title=f"Vendor questionnaire — {vendor['name']}",
        body_md=va.questionnaire_markdown(q, vendor, answers, va.list_files(conn, user.tenant_id, qid), res),
        classification="CONFIDENTIAL", version_label=today_iso(), status=q["status"],
        org=lh["org"], logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"], logo_h=lh["height"])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.exported", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"format": "pdf"})
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(_export_name(vendor, "pdf"))})


@agg_router.get("/questionnaires/{qid}/export.xlsx")
@_safe("export vendor questionnaire xlsx")
def export_xlsx(qid: str, user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    from openpyxl import Workbook
    q, vendor, answers = _export_bits(conn, user.tenant_id, qid)
    wb = Workbook()
    ws = wb.active
    ws.title = "Questionnaire"
    ws.append(["Section", "#", "Question", "Critical", "Weight", "Answer", "Comment", "Answered by",
               "Review", "Reviewer note"])
    for a in answers:
        ws.append([a["section"], a["number"], a["text"], "yes" if a["is_critical"] else "", a["weight"],
                   a["value"], a["comment"], a["answered_by"], a["review_status"], a["reviewer_note"]])
    buf = io.BytesIO()
    wb.save(buf)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.exported", entity_type="vendor_questionnaire",
                 entity_id=qid, detail={"format": "xlsx"})
    return Response(content=buf.getvalue(),
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": attachment(_export_name(vendor, "xlsx"))})


@agg_router.post("/questionnaires/{qid}/cancel")
@_safe("cancel vendor questionnaire")
def cancel(qid: str, user: Principal = Depends(require("third_parties", "edit"))):
    vq = t("vendor_questionnaires")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] not in OPEN_STATUSES:
            raise HTTPException(409, f"a {q['status'].lower()} questionnaire cannot be cancelled")
        now = now_iso()
        conn.execute(update(vq).where(vq.c.id == qid, vq.c.tenant_id == user.tenant_id).values(
            status="CANCELLED", token_revoked_at=q["token_revoked_at"] or (now if q["token_hash"] else None)))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.cancelled", entity_type="vendor_questionnaire", entity_id=qid)
    return {"ok": True}


@agg_router.delete("/questionnaires/{qid}")
@_safe("delete vendor questionnaire")
def delete_questionnaire(qid: str, user: Principal = Depends(require("third_parties", "delete"))):
    vq, vqf, files = t("vendor_questionnaires"), t("vendor_questionnaire_files"), t("files")
    with engine.begin() as conn:
        q = _questionnaire(conn, user.tenant_id, qid, lock=True)
        if q["status"] not in ("DRAFT", "CANCELLED"):
            raise HTTPException(409, "only a draft or cancelled questionnaire can be deleted")
        blobs = conn.execute(select(files.c.id, files.c.storage_key)
                             .join(vqf, and_(vqf.c.file_id == files.c.id, vqf.c.tenant_id == files.c.tenant_id))
                             .where(vqf.c.questionnaire_id == qid, vqf.c.tenant_id == user.tenant_id,
                                    files.c.purpose == "VENDOR_UPLOAD")).all()
        conn.execute(delete(vq).where(vq.c.id == qid, vq.c.tenant_id == user.tenant_id))
        if blobs:   # files is RESTRICT-referenced by vendor_questionnaire_files, gone with the cascade
            conn.execute(delete(files).where(files.c.id.in_([b.id for b in blobs]),
                                             files.c.tenant_id == user.tenant_id))
        # The assessment row the questionnaire created stays only if it carries a decision.
        asm = t("third_party_assessments")
        conn.execute(delete(asm).where(asm.c.id == q["third_party_assessment_id"],
                                       asm.c.tenant_id == user.tenant_id, asm.c.outcome.is_(None),
                                       asm.c.assessed_at.is_(None), asm.c.evidence_id.is_(None), asm.c.notes.is_(None),
                                       ~select(vq.c.id).where(vq.c.third_party_assessment_id == asm.c.id).exists()))
    for b in blobs:
        storage.delete(b.storage_key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vendor_questionnaire.deleted", entity_type="vendor_questionnaire", entity_id=qid)
    return {"ok": True}


@agg_router.get("/summary")
@_safe("vendor assessment summary")
def summary(user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    profiles = _profiles(conn, user.tenant_id)
    tiers = {n: {"tier": n, "vendors": 0, "overdue": 0, "due_soon": 0, "never_assessed": 0,
                 "open_questionnaires": 0} for n in (1, 2, 3)}
    for p in profiles:
        b = tiers[p["tier"]]
        b["vendors"] += 1
        if p["reassessment"] in ("overdue", "due_soon", "never_assessed"):
            b[p["reassessment"]] += 1
        if p["open_questionnaire"]:
            b["open_questionnaires"] += 1
    vq = t("vendor_questionnaires")
    by_status = dict(conn.execute(select(vq.c.status, func.count()).where(
        vq.c.tenant_id == user.tenant_id).group_by(vq.c.status)).all())
    asm = t("third_party_assessments")
    since = va.add_days(today_iso(), -90)
    outcomes = dict(conn.execute(select(asm.c.outcome, func.count()).where(
        asm.c.tenant_id == user.tenant_id, asm.c.outcome.isnot(None), asm.c.assessed_at >= since)
        .group_by(asm.c.outcome)).all())
    return {"tiers": list(tiers.values()), "questionnaires": by_status,
            "outcomes_90d": {o: outcomes.get(o, 0) for o in ("PASS", "PASS_WITH_ACTIONS", "FAIL")},
            "tier_months": va.TIER_MONTHS}


@agg_router.get("/questionnaires.csv")
@_safe("vendor questionnaires csv")
def questionnaires_csv(user: Principal = Depends(require("third_parties", "view")), conn=Depends(get_conn)):
    rows = list_questionnaires.__wrapped__(status=None, third_party_id=None, tier=None, user=user, conn=conn)
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["third_party_name", "template_name", "status", "tier", "answered", "total", "expires_at",
            "submitted_at", "score_pct", "outcome", "assessment_expires_at"]
    w.writerow(cols)
    for r in rows:
        w.writerow(["" if r.get(c) is None else str(r[c]) for c in cols])
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(f"vendor-questionnaires-{today_iso()}.csv")})
