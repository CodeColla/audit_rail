"""#35 — PUBLIC, unauthenticated: the vendor's questionnaire form.

    GET    /api/vendor-questionnaire/{tenant_id}.{token}                  the questionnaire
    PUT    /api/vendor-questionnaire/{tenant_id}.{token}/answers          save a draft
    POST   /api/vendor-questionnaire/{tenant_id}.{token}/files            attach a file
    DELETE /api/vendor-questionnaire/{tenant_id}.{token}/files/{file_id}  remove own attachment
    POST   /api/vendor-questionnaire/{tenant_id}.{token}/submit           submit with attestation

The #56 pattern: the tenant id is in the URL, so each route binds it as the request's scope and
only then looks up sha256(token) UNDER row-level security — no SECURITY DEFINER lookup, and a
wrong tenant prefix simply finds nothing. A malformed ref, an unknown token and a wrong tenant
all answer the same 404. A *valid* token whose questionnaire is expired, revoked, cancelled or
already submitted answers 410 with a fixed message: with a 256-bit token, saying why reveals
nothing guessable, and it tells a vendor to ask for a new link.

The vendor sees only the questions, its own answers and its own uploads: no scores, weights,
critical flags, fail values, review notes or internal ids beyond its answers' and files' own.
Files are stored with purpose VENDOR_UPLOAD and this router touches no other purpose.
"""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from pydantic import Field
from sqlalchemy import and_, delete, select, update

from api.core import activity, storage
from api.core.client_ip import client_ip
from api.core.database import engine, set_request_tenant, t
from api.core.logging import logger
from api.core.rate_limit import Windows
from api.core.util import StrictModel, now_iso
from api.domain import vendor_assessments as va

public_router = APIRouter(prefix="/vendor-questionnaire", tags=["vendor questionnaire (public)"])

NOT_FOUND = "Not found."
HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
           "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer"}
READ_LIMIT_PER_IP = (120, 60)
WRITE_LIMIT_PER_IP = (60, 600)
WRITE_LIMIT_PER_QUESTIONNAIRE = (600, 3600)
MAX_JSON_BYTES = 1024 * 1024
SAVE_LOG_EVERY_SECONDS = 600

_windows = Windows()


def reset_rate_limits() -> None:
    """For tests: forget every window."""
    _windows.reset()


def _headers(response: Response) -> None:
    response.headers.update(HEADERS)


def _gone(detail: str) -> HTTPException:
    return HTTPException(410, detail, headers=HEADERS)


def _resolve(ref: str) -> tuple[str, dict]:
    """(tenant id, questionnaire row) for a valid token, else 404. State is not checked here."""
    parsed = va.parse_ref(ref)
    if parsed is None:
        raise HTTPException(404, NOT_FOUND, headers=HEADERS)
    tenant_id, token = parsed
    set_request_tenant(tenant_id)
    vq = t("vendor_questionnaires")
    with engine.connect() as conn:
        row = conn.execute(select(vq).where(
            vq.c.tenant_id == tenant_id, vq.c.token_hash == va.token_hash(token))).mappings().first()
    if row is None:
        raise HTTPException(404, NOT_FOUND, headers=HEADERS)
    return tenant_id, dict(row)


def _org(conn, tenant_id: str) -> str:
    return conn.execute(select(t("tenants").c.name).where(t("tenants").c.id == tenant_id)).scalar() or "us"


def _require_open(conn, tenant_id: str, q: dict) -> None:
    if q["status"] in ("SUBMITTED", "REVIEWED"):
        raise _gone("This questionnaire has already been submitted — thank you. "
                    f"If you need to change an answer, ask {_org(conn, tenant_id)} to reopen it.")
    if (q["status"] != "SENT" or q["token_revoked_at"]
            or not q["expires_at"] or q["expires_at"] <= now_iso()):
        raise _gone(f"This link has expired or was withdrawn — ask {_org(conn, tenant_id)} for a new one.")


def _actor(q: dict) -> str:
    return f"vendor · {q.get('respondent_email') or q.get('respondent_name') or 'respondent'}"[:200]


def _read_limit(request: Request) -> str:
    ip = client_ip(request)
    _windows.hit(f"r:{ip}", *READ_LIMIT_PER_IP)
    return ip


def _write_limit(request: Request) -> str:
    ip = client_ip(request)
    _windows.hit(f"w:{ip}", *WRITE_LIMIT_PER_IP)
    return ip


def _body_cap(request: Request) -> None:
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_JSON_BYTES:
        raise HTTPException(413, "request too large", headers=HEADERS)


@public_router.get("/{ref}")
def view(ref: str, request: Request, response: Response):
    ip = _read_limit(request)
    tenant_id, q = _resolve(ref)
    _headers(response)
    try:
        with engine.begin() as conn:
            _require_open(conn, tenant_id, q)
            vq, tp, tpl = t("vendor_questionnaires"), t("third_parties"), t("vendor_questionnaire_templates")
            first = conn.execute(update(vq).where(
                vq.c.id == q["id"], vq.c.tenant_id == tenant_id, vq.c.first_opened_at.is_(None)
            ).values(first_opened_at=now_iso()).returning(vq.c.id)).scalar()
            vendor_name = conn.execute(select(tp.c.name).where(
                tp.c.id == q["third_party_id"], tp.c.tenant_id == tenant_id)).scalar()
            intro = conn.execute(select(tpl.c.intro_text).where(
                tpl.c.id == q["template_id"], tpl.c.tenant_id == tenant_id)).scalar() if q["template_id"] else None
            answers = va.answers_of(conn, tenant_id, q["id"])
            files = va.list_files(conn, tenant_id, q["id"])
            org = _org(conn, tenant_id)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"vendor questionnaire view failed: {e!r}")
        raise HTTPException(500, "something went wrong — try again", headers=HEADERS)
    if first:
        activity.log(tenant_id=tenant_id, actor_user_id=None, actor_kind="external",
                     actor_ip=va.safe_ip(ip), actor_label=_actor(q), action="vendor_questionnaire.opened",
                     entity_type="vendor_questionnaire", entity_id=q["id"])
    by_answer: dict[str | None, list[dict]] = {}
    for f in files:
        by_answer.setdefault(f["answer_id"], []).append(
            {"id": f["id"], "name": f["name"], "size": f["size"], "uploaded_by": f["uploaded_by"]})
    sections: list[dict] = []
    for a in answers:
        if not sections or sections[-1]["title"] != a["section"]:
            sections.append({"title": a["section"], "answers": []})
        sections[-1]["answers"].append({
            "id": a["id"], "number": a["number"], "text": a["text"], "guidance": a["guidance"],
            "response_scale": list(a["response_scale"]), "evidence_requested": a["evidence_requested"],
            "value": a["value"], "comment": a["comment"], "files": by_answer.get(a["id"], [])})
    return {"org_name": org, "vendor_name": vendor_name, "template_name": q["template_name"],
            "intro": intro, "attestation_text": q["attestation_text"], "expires_at": q["expires_at"],
            "status": q["status"], "respondent_name": q["respondent_name"], "last_saved_at": q["last_saved_at"],
            "sections": sections, "files": by_answer.get(None, []),
            "limits": {"max_file_mb": va.MAX_FILE_BYTES // (1024 * 1024),
                       "max_files": va.MAX_FILES_PER_QUESTIONNAIRE,
                       "extensions": sorted(va.ALLOWED)}}


class VendorAnswer(StrictModel):
    answer_id: str = Field(max_length=64)
    value: str | None = Field(None, max_length=32)
    comment: str | None = Field(None, max_length=4000)


class SaveIn(StrictModel):
    answers: list[VendorAnswer] = Field(max_length=500)


@public_router.put("/{ref}/answers")
def save(ref: str, body: SaveIn, request: Request, response: Response, _cap=Depends(_body_cap)):
    ip = _write_limit(request)
    tenant_id, q = _resolve(ref)
    _windows.hit(f"wq:{q['id']}", *WRITE_LIMIT_PER_QUESTIONNAIRE)
    _headers(response)
    ans, vq = t("vendor_questionnaire_answers"), t("vendor_questionnaires")
    try:
        with engine.begin() as conn:
            q = dict(conn.execute(select(vq).where(vq.c.id == q["id"], vq.c.tenant_id == tenant_id)
                                  .with_for_update()).mappings().first())
            _require_open(conn, tenant_id, q)
            scales = {r.id: list(r.response_scale) for r in conn.execute(
                select(ans.c.id, ans.c.response_scale).where(ans.c.tenant_id == tenant_id,
                                                             ans.c.questionnaire_id == q["id"]))}
            now = now_iso()
            for a in body.answers:
                if a.answer_id not in scales:
                    raise HTTPException(400, "an answer does not belong to this questionnaire", headers=HEADERS)
                if a.value is not None and a.value not in scales[a.answer_id]:
                    raise HTTPException(400, f"{a.value!r} is not one of this question's responses",
                                        headers=HEADERS)
                conn.execute(update(ans).where(ans.c.id == a.answer_id, ans.c.tenant_id == tenant_id).values(
                    value=a.value, comment=(a.comment or "").strip() or None, answered_by="VENDOR",
                    answered_by_user_id=None, answered_at=now))
            conn.execute(update(vq).where(vq.c.id == q["id"], vq.c.tenant_id == tenant_id)
                         .values(last_saved_at=now))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"vendor questionnaire save failed: {e!r}")
        raise HTTPException(500, "something went wrong — try again", headers=HEADERS)
    prev = q["last_saved_at"]
    quiet = True
    if prev:
        try:
            last = dt.datetime.strptime(prev[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
            quiet = (dt.datetime.now(dt.timezone.utc) - last).total_seconds() >= SAVE_LOG_EVERY_SECONDS
        except ValueError:
            quiet = True
    if quiet:
        activity.log(tenant_id=tenant_id, actor_user_id=None, actor_kind="external", actor_ip=va.safe_ip(ip),
                     actor_label=_actor(q), action="vendor_questionnaire.saved",
                     entity_type="vendor_questionnaire", entity_id=q["id"], detail={"answers": len(body.answers)})
    return {"ok": True, "saved": len(body.answers), "last_saved_at": now}


@public_router.post("/{ref}/files", status_code=201)
async def upload(ref: str, request: Request, response: Response, file: UploadFile = File(...),
                 answer_id: str | None = Form(None)):
    ip = _write_limit(request)
    tenant_id, q = _resolve(ref)
    _windows.hit(f"wq:{q['id']}", *WRITE_LIMIT_PER_QUESTIONNAIRE)
    _headers(response)
    data = await file.read(va.MAX_FILE_BYTES + 1)
    vq = t("vendor_questionnaires")
    try:
        with engine.begin() as conn:
            q = dict(conn.execute(select(vq).where(vq.c.id == q["id"], vq.c.tenant_id == tenant_id)
                                  .with_for_update()).mappings().first())
            _require_open(conn, tenant_id, q)
            out = va.store_file(conn, tenant_id, q["id"], data, file.filename or "upload",
                                uploaded_by="VENDOR", answer_id=answer_id or None)
    except ValueError as e:
        raise HTTPException(413 if "10 MB" in str(e) else 400, str(e), headers=HEADERS)
    except LookupError as e:
        raise HTTPException(400, str(e), headers=HEADERS)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"vendor questionnaire upload failed: {e!r}")
        raise HTTPException(500, "something went wrong — try again", headers=HEADERS)
    activity.log(tenant_id=tenant_id, actor_user_id=None, actor_kind="external", actor_ip=va.safe_ip(ip),
                 actor_label=_actor(q), action="vendor_questionnaire.file_uploaded",
                 entity_type="vendor_questionnaire", entity_id=q["id"],
                 detail={"name": out["name"], "sha256": out["sha256"], "size": out["size"], "by": "VENDOR"})
    return {"id": out["id"], "name": out["name"], "size": out["size"]}


@public_router.delete("/{ref}/files/{file_id}")
def remove_file(ref: str, file_id: str, request: Request, response: Response):
    ip = _write_limit(request)
    tenant_id, q = _resolve(ref)
    _windows.hit(f"wq:{q['id']}", *WRITE_LIMIT_PER_QUESTIONNAIRE)
    _headers(response)
    vqf, files, vq = t("vendor_questionnaire_files"), t("files"), t("vendor_questionnaires")
    try:
        with engine.begin() as conn:
            q = dict(conn.execute(select(vq).where(vq.c.id == q["id"], vq.c.tenant_id == tenant_id)
                                  .with_for_update()).mappings().first())
            _require_open(conn, tenant_id, q)
            row = conn.execute(
                select(vqf.c.id, vqf.c.file_id, files.c.storage_key, files.c.original_name)
                .join(files, and_(files.c.id == vqf.c.file_id, files.c.tenant_id == vqf.c.tenant_id))
                .where(vqf.c.id == file_id, vqf.c.tenant_id == tenant_id, vqf.c.questionnaire_id == q["id"],
                       vqf.c.uploaded_by == "VENDOR", files.c.purpose == "VENDOR_UPLOAD")).mappings().first()
            if row is None:
                raise HTTPException(404, NOT_FOUND, headers=HEADERS)
            conn.execute(delete(vqf).where(vqf.c.id == row["id"], vqf.c.tenant_id == tenant_id))
            conn.execute(delete(files).where(files.c.id == row["file_id"], files.c.tenant_id == tenant_id,
                                             files.c.purpose == "VENDOR_UPLOAD"))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"vendor questionnaire file delete failed: {e!r}")
        raise HTTPException(500, "something went wrong — try again", headers=HEADERS)
    storage.delete(row["storage_key"])
    activity.log(tenant_id=tenant_id, actor_user_id=None, actor_kind="external", actor_ip=va.safe_ip(ip),
                 actor_label=_actor(q), action="vendor_questionnaire.file_deleted",
                 entity_type="vendor_questionnaire", entity_id=q["id"], detail={"name": row["original_name"]})
    return {"ok": True}


class SubmitIn(StrictModel):
    submitter_name: str = Field(min_length=1, max_length=200)
    submitter_email: str | None = Field(None, max_length=254)
    attest: bool


@public_router.post("/{ref}/submit")
def submit(ref: str, body: SubmitIn, request: Request, response: Response, _cap=Depends(_body_cap)):
    ip = _write_limit(request)
    tenant_id, q = _resolve(ref)
    _windows.hit(f"wq:{q['id']}", *WRITE_LIMIT_PER_QUESTIONNAIRE)
    _headers(response)
    if not body.attest:
        raise HTTPException(400, "tick the confirmation to submit", headers=HEADERS)
    if not body.submitter_name.strip():
        raise HTTPException(400, "enter your name to submit", headers=HEADERS)
    email = (body.submitter_email or "").strip().lower() or None
    if email and ("@" not in email or " " in email):
        raise HTTPException(400, "that email address does not look right", headers=HEADERS)
    tp = t("third_parties")
    try:
        with engine.begin() as conn:
            _require_open(conn, tenant_id, q)
            missing = va.unanswered_numbers(conn, tenant_id, q["id"])
            if missing:
                raise HTTPException(400, "Please answer every question before submitting (choose N/A where "
                                         "it does not apply). Unanswered: " + ", ".join(missing[:30])
                                    + ("…" if len(missing) > 30 else ""), headers=HEADERS)
            if not va.submit(conn, tenant_id, q["id"], submitter_name=body.submitter_name.strip(),
                             submitter_email=email, ip=ip):
                raise _gone("This questionnaire has already been submitted, or the link is no longer valid.")
            vendor = dict(conn.execute(select(tp).where(tp.c.id == q["third_party_id"],
                                                        tp.c.tenant_id == tenant_id)).mappings().first())
            va.after_submit(conn, tenant_id, q, vendor)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"vendor questionnaire submit failed: {e!r}")
        raise HTTPException(500, "something went wrong — try again", headers=HEADERS)
    activity.log(tenant_id=tenant_id, actor_user_id=None, actor_kind="external", actor_ip=va.safe_ip(ip),
                 actor_label=f"vendor · {email or body.submitter_name.strip()}"[:200],
                 action="vendor_questionnaire.submitted", entity_type="vendor_questionnaire",
                 entity_id=q["id"], detail={"submitter_name": body.submitter_name.strip()[:200]})
    return {"ok": True, "status": "SUBMITTED"}
