"""Certification frameworks, their clauses, and readiness (P5-S9 Slice B).

See `api/frameworks.py` for the model and the licensing constraint. In short: a **clause** is
what an auditor asks, a **control** is what we do, and `control_clause_map` is many-to-many so
one control can answer ISO, SOC 2 and RBI at once.

Gated on the existing **`controls`** permission module rather than a new one: frameworks are
part of the control library, and adding a module to `api/permissions.py` re-shapes every role
in every organisation for what is really the same surface.
"""

from __future__ import annotations

import uuid

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from api.core import activity
from api.core.logging import logger
from api.domain import importer, reports
from api.domain import readiness as readiness_domain
from api.rendering import branding, docx_export, render, xlsx_io
from api.rendering.filenames import attachment
from api.core.config import settings
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.permissions import require
from api.core.util import StrictModel, natural_key, now_iso, today_iso

router = APIRouter(prefix="/frameworks", tags=["frameworks"])


def _framework(conn, tenant_id: str, framework_id: str) -> dict:
    row = conn.execute(select(t("frameworks")).where(
        t("frameworks").c.id == framework_id,
        t("frameworks").c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "framework not found")
    return dict(row)


class FrameworkIn(StrictModel):
    code: str
    name: str
    version: str | None = None


class FrameworkPatch(StrictModel):
    name: str | None = None
    version: str | None = None


class ClauseIn(StrictModel):
    ref: str
    title: str
    description: str | None = None
    sort_order: int | None = None


# ─────────────────────────────────────────────────────────────── frameworks

@router.get("")
def list_frameworks(user: Principal = Depends(require("controls", "view")),
                    conn=Depends(get_conn)):
    """Every framework with its clause count and how much of it is covered.

    "Covered" means a clause has at least one **applicable** control mapped to it. It says
    nothing about whether that control's evidence is current — that is what the readiness view
    is for, and conflating the two would let an organisation read 100% while every piece of
    proof behind it had expired.
    """
    fw, fc, ccm, c = (t("frameworks"), t("framework_clauses"),
                      t("control_clause_map"), t("controls"))
    out = []
    for f in conn.execute(select(fw).where(fw.c.tenant_id == user.tenant_id)
                          .order_by(fw.c.code)).mappings():
        total = conn.execute(select(func.count()).select_from(fc)
                             .where(fc.c.framework_id == f["id"])).scalar() or 0
        covered = conn.execute(
            select(func.count(func.distinct(fc.c.id)))
            .select_from(fc.join(ccm, ccm.c.clause_id == fc.c.id)
                           .join(c, c.c.id == ccm.c.control_id))
            .where(fc.c.framework_id == f["id"],
                   # Scoped explicitly even though the framework is already the caller's:
                   # every other query in this router filters the map by tenant, and a join
                   # that is only *implicitly* safe is the kind that stops being safe when
                   # someone edits the surrounding query.
                   ccm.c.tenant_id == user.tenant_id,
                   c.c.status == "active",
                   c.c.applicability == "applicable")).scalar() or 0
        out.append({**dict(f), "clause_count": total, "covered_count": covered,
                    "coverage_pct": round(100 * covered / total) if total else 0})
    return out


@router.post("", status_code=201)
def create_framework(body: FrameworkIn,
                     user: Principal = Depends(require("controls", "add"))):
    fid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        try:
            conn.execute(insert(t("frameworks")).values(
                id=fid, tenant_id=user.tenant_id, code=body.code.strip(),
                name=body.name.strip(), version=(body.version or "").strip() or None,
                source="IMPORTED", created_at=now, updated_at=now))
        except IntegrityError:
            raise HTTPException(409, f"a framework with the code {body.code!r} already exists")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="framework.created", entity_type="framework", entity_id=fid,
                 detail={"code": body.code})
    return {"id": fid}


@router.patch("/{framework_id}")
def update_framework(framework_id: str, body: FrameworkPatch,
                     user: Principal = Depends(require("controls", "edit"))):
    vals = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None}
    if not vals:
        return {"ok": True}
    with engine.begin() as conn:
        _framework(conn, user.tenant_id, framework_id)
        conn.execute(update(t("frameworks")).where(
            t("frameworks").c.id == framework_id).values(**vals, updated_at=now_iso()))
    return {"ok": True}


@router.delete("/{framework_id}")
def delete_framework(framework_id: str,
                     user: Principal = Depends(require("controls", "delete"))):
    """Remove a framework and its clauses. Controls are untouched.

    `framework_clauses` cascades from the framework, and `control_clause_map` cascades from
    the clause — so the mappings disappear with it, but every control (and all its evidence,
    documents and answers) survives. That asymmetry is the point of the whole design: our
    controls are ours, and a certification is just a lens over them.
    """
    with engine.begin() as conn:
        f = _framework(conn, user.tenant_id, framework_id)
        # The SoA's framework FK is RESTRICT, so its header goes first (its clause rows
        # cascade). A stored SoA document is a record in its own right and stays in Documents.
        conn.execute(delete(t("statements_of_applicability")).where(
            t("statements_of_applicability").c.framework_id == framework_id,
            t("statements_of_applicability").c.tenant_id == user.tenant_id))
        conn.execute(delete(t("frameworks")).where(
            t("frameworks").c.id == framework_id,
            t("frameworks").c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="framework.deleted", entity_type="framework", entity_id=framework_id,
                 detail={"code": f["code"]})
    return {"ok": True}


# ─────────────────────────────────────────────────────────────── clauses

@router.get("/{framework_id}/clauses")
def list_clauses(framework_id: str, user: Principal = Depends(require("controls", "view")),
                 conn=Depends(get_conn)):
    _framework(conn, user.tenant_id, framework_id)
    fc, ccm, c = t("framework_clauses"), t("control_clause_map"), t("controls")
    clauses = sorted((dict(r) for r in conn.execute(
        select(fc).where(fc.c.framework_id == framework_id)).mappings()),
        key=lambda r: (r["sort_order"], natural_key(r["ref"])))

    mapped: dict[str, list[dict]] = {}
    for r in conn.execute(
            select(ccm.c.clause_id, c.c.id, c.c.code, c.c.statement, c.c.applicability)
            .select_from(ccm.join(c, c.c.id == ccm.c.control_id))
            .where(ccm.c.tenant_id == user.tenant_id, c.c.status == "active")).mappings():
        mapped.setdefault(r["clause_id"], []).append({
            "id": r["id"], "code": r["code"], "statement": r["statement"],
            "applicability": r["applicability"]})
    return [{**cl, "controls": mapped.get(cl["id"], [])} for cl in clauses]


@router.post("/{framework_id}/clauses", status_code=201)
def add_clause(framework_id: str, body: ClauseIn,
               user: Principal = Depends(require("controls", "edit"))):
    with engine.begin() as conn:
        _framework(conn, user.tenant_id, framework_id)
        cid = str(uuid.uuid4())
        try:
            conn.execute(insert(t("framework_clauses")).values(
                id=cid, tenant_id=user.tenant_id, framework_id=framework_id,
                ref=body.ref.strip(), title=body.title.strip(),
                description=(body.description or "").strip() or None,
                sort_order=body.sort_order or 0))
        except IntegrityError:
            raise HTTPException(409, f"clause {body.ref!r} already exists in this framework")
    return {"id": cid}


@router.delete("/{framework_id}/clauses/{clause_id}")
def delete_clause(framework_id: str, clause_id: str,
                  user: Principal = Depends(require("controls", "edit"))):
    with engine.begin() as conn:
        _framework(conn, user.tenant_id, framework_id)
        fc = t("framework_clauses")
        conn.execute(delete(fc).where(fc.c.id == clause_id,
                                      fc.c.tenant_id == user.tenant_id,
                                      fc.c.framework_id == framework_id))
    return {"ok": True}


# ─────────────────────────────────────────────────────────────── readiness

@router.get("/{framework_id}/readiness")
def readiness(framework_id: str, user: Principal = Depends(require("controls", "view")),
              conn=Depends(get_conn)):
    """Per clause: is it covered, and is the proof behind it still current?

    The three states and how they are decided live in `api/domain/readiness.py`, shared with the
    downloadable report below so the two can never disagree (#29). Each clause also carries its
    newest evidence and the policy templates tagged to it — additive fields; the states are
    unchanged.
    """
    _framework(conn, user.tenant_id, framework_id)
    return readiness_domain.compute(conn, user.tenant_id, framework_id)


DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def _report_name(f: dict, kind: str, ext: str) -> str:
    return f"{f['code']} {kind} {today_iso()}.{ext}"


@router.get("/{framework_id}/readiness.{fmt}")
def readiness_report(framework_id: str, fmt: str,
                     user: Principal = Depends(require("controls", "view")),
                     conn=Depends(get_conn)):
    """The readiness view as a document to hand a stakeholder: PDF or DOCX (#29, decision 2).

    Built from the same `readiness_domain.compute` as the screen, so its counts are the screen's.
    """
    if fmt not in ("pdf", "docx"):
        raise HTTPException(404, "report format must be pdf or docx")
    try:
        f = _framework(conn, user.tenant_id, framework_id)
        data = readiness_domain.compute(conn, user.tenant_id, framework_id)
        body = reports.readiness_html(f, data, today_iso())
        title = f"Readiness report — {f['name']}"
        brand = branding.letterhead(conn, user.tenant_id)
        if fmt == "pdf":
            out, _engine = render.render_pdf(
                title=title, body_md=body, classification="INTERNAL", version_label=today_iso(),
                status="REPORT", content_format="HTML", org=brand["org"],
                logo_data_uri=brand["logo_data_uri"], logo_w=brand["width"],
                logo_h=brand["height"])
            mime = "application/pdf"
        else:
            out = docx_export.render_docx(
                title=title, body_html=body, classification="INTERNAL",
                version_label=today_iso(), status="REPORT", content_format="HTML",
                org=brand["org"], logo=brand["logo"], logo_mime=brand["logo_mime"])
            mime = DOCX_MIME
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"readiness report failed for framework {framework_id}: {e}")
        raise HTTPException(500, "could not build the report — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="framework.readiness_report_downloaded", entity_type="framework",
                 entity_id=framework_id, detail={"format": fmt, "summary": data["summary"]})
    return Response(out, media_type=mime, headers={"Content-Disposition": attachment(
        _report_name(f, "readiness report", fmt))})


# ─────────────────────────────────────────────────────────────── clause import

#: One spec drives the downloadable template, the mapping UI and the row builder — the same
#: shape `api/register_imports.py` uses, and for the same reason: a column that exists in one
#: and not the others is drift nobody notices until an import silently drops data.
CLAUSE_COLUMNS = [
    {"key": "ref", "label": "Reference", "required": True,
     "help": "the clause number as the standard writes it, e.g. A.8.5 or CC6.1"},
    {"key": "title", "label": "Title", "required": True,
     "help": "the clause's short name"},
    {"key": "description", "label": "Description", "required": False,
     "help": "the full text, if your licence lets you store it"},
]
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _build_clause(mapped: dict, _resolver) -> dict:
    return {
        "ref": importer.require(mapped, "ref", "Reference"),
        "title": importer.require(mapped, "title", "Title"),
        "description": (mapped.get("description") or "").strip() or None,
    }


def _clause_friendly(e: Exception) -> str:
    s = str(getattr(e, "orig", e))
    if "duplicate key" in s:
        return "this framework already has a clause with that reference"
    return s.split("\n")[0][:200]


@router.get("/{framework_id}/import/columns")
def clause_import_columns(framework_id: str,
                          user: Principal = Depends(require("controls", "view")),
                          conn=Depends(get_conn)):
    f = _framework(conn, user.tenant_id, framework_id)
    return {"noun": f"{f['name']} clauses", "columns": CLAUSE_COLUMNS}


@router.get("/{framework_id}/import/template.xlsx")
def clause_import_template(framework_id: str,
                           user: Principal = Depends(require("controls", "view")),
                           conn=Depends(get_conn)):
    f = _framework(conn, user.tenant_id, framework_id)
    data = xlsx_io.build_template(CLAUSE_COLUMNS, sheet_name="Clauses")
    return Response(data, media_type=XLSX_MIME, headers={
        "Content-Disposition": f'attachment; filename="{f["code"]}-clauses-template.xlsx"'})


@router.post("/{framework_id}/import")
async def import_clauses(
    framework_id: str,
    file: UploadFile = File(...),
    mapping: str | None = Form(None, description="JSON {our_field: their_header}"),
    user: Principal = Depends(require("controls", "edit")),
):
    """Bring your own clause list.

    This is the primary path for any standard we do not ship, and the reason we never have to
    bundle licensed text: an organisation with a copy of ISO 27001 or the TSC pastes its own
    wording into a spreadsheet and imports it. Row-level errors are reported individually, so
    one malformed reference does not cost the other four hundred.
    """
    with engine.begin() as conn:
        _framework(conn, user.tenant_id, framework_id)

    raw = await file.read()
    if len(raw) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, f"file exceeds {settings.max_upload_mb} MB limit")
    try:
        headers, rows = xlsx_io.read_rows(raw)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    except Exception:                                            # noqa: BLE001
        raise HTTPException(400, "could not read that file — is it a .xlsx or .csv?") from None
    if not rows:
        raise HTTPException(400, "that file has a header row but no data rows")

    if mapping:
        try:
            user_map = json.loads(mapping)
        except json.JSONDecodeError:
            raise HTTPException(400, "mapping must be JSON") from None
        if not isinstance(user_map, dict):
            raise HTTPException(400, "mapping must be a JSON object")
        known = {c["key"] for c in CLAUSE_COLUMNS}
        col_map = {k: v for k, v in user_map.items() if k in known and v in headers}
    else:
        # A downloaded-and-filled template just works. Nothing fuzzier: guessing that
        # "Clause No." means `ref` is how an import quietly fills the wrong column.
        col_map = {c["key"]: c["label"] for c in CLAUSE_COLUMNS if c["label"] in headers}

    missing = [c for c in CLAUSE_COLUMNS if c["required"] and c["key"] not in col_map]
    if missing:
        raise HTTPException(400, "map a column to " + ", ".join(c["label"] for c in missing))

    with engine.begin() as conn:
        # `framework_clauses` has no created_at/updated_at, and framework_id comes from the
        # URL rather than the file — hence timestamps=False and `extra`.
        result = importer.import_rows(
            conn, tenant_id=user.tenant_id, table="framework_clauses", rows=rows,
            mapping=col_map, build=_build_clause, label_key="ref",
            friendly=_clause_friendly, extra={"framework_id": framework_id},
            timestamps=False)

    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="framework.clauses_imported", entity_type="framework",
                 entity_id=framework_id,
                 detail={"created": result["created"], "failed": result["failed"]})
    return result
