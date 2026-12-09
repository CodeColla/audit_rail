"""Questionnaire answer library (#28) — approved answers that can be applied to any audit question.

Distinct from a control's stock_response (api/routers/library.py): that answers "this control,
Yes/No/N-A"; this answers "this question wording", with a paragraph, a source and evidence links.

Permissions: the `answer_library` module (view / edit). Edit covers create, edit, approve and
retire; anyone holding it may approve, their own entries included. The two workspace actions
need a permission on each side, because a custom role can hold one module without the other:
applying writes an audit answer (audits.edit) from an entry (answer_library.view); saving to the
library writes an entry (answer_library.edit) from an audit answer (audits.view).

Every query also filters on the caller's tenant: RLS is the backstop, not the only check.
"""

from __future__ import annotations

import re
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status as http_status
from pydantic import Field
from sqlalchemy import delete as sqldelete, func, insert, select, update

from api.core import activity, webhooks
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import MODULE_LABELS, load_permissions, require
from api.core.util import StrictModel, now_iso
from api.domain.mapping import toks

router = APIRouter(prefix="/answer-library", tags=["answer-library"])
# Save-to-library and apply act on one audit question, so they mount under /assessments next to
# the existing response routes; they live here because the library owns their rules.
assessment_router = APIRouter(prefix="/assessments", tags=["answer-library"])

VALUES = ("yes", "partial", "no", "na")
STATUSES = ("DRAFT", "APPROVED", "RETIRED")
#: Minimum Jaccard similarity of question tokens before a library answer is suggested.
SUGGEST_THRESHOLD = 0.6
SUGGEST_LIMIT = 5
#: Fields whose change means the approved wording is no longer what was approved.
_CONTENT_FIELDS = ("title", "question_text", "response_value", "answer_text",
                   "na_justification", "source_note")


# --------------------------------------------------------------- helpers

def norm_question(text: str) -> str:
    """Lower-case, punctuation to spaces, whitespace collapsed — the key exact matches use."""
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", (text or "").lower())).strip()


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _also_require(user: Principal, module: str, action: str) -> None:
    """A second permission on top of the route's own `require()` dependency."""
    if (module, action) not in load_permissions(user):
        raise HTTPException(
            http_status.HTTP_403_FORBIDDEN,
            f"You do not have permission to {action} {MODULE_LABELS.get(module, module)}.")


def _entry(conn, tenant_id: str, entry_id: str) -> dict:
    e = t("answer_library_entries")
    row = conn.execute(select(e).where(e.c.id == entry_id, e.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "library entry not found")
    return dict(row)


def _assessment(conn, tenant_id: str, assessment_id: str) -> dict:
    a = t("assessments")
    row = conn.execute(select(a).where(a.c.id == assessment_id, a.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "assessment not found")
    return dict(row)


def _question_in_assessment(conn, assessment: dict, question_id: str) -> dict:
    q = t("questions")
    ques = conn.execute(select(q).where(q.c.id == question_id,
                                        q.c.template_id == assessment["template_id"])
                        ).mappings().first()
    if ques is None:
        raise HTTPException(404, "question not part of this assessment")
    return dict(ques)


def _ids_in_tenant(conn, table: str, tenant_id: str, ids: list[str], what: str) -> None:
    if not ids:
        return
    tb = t(table)
    found = set(conn.execute(select(tb.c.id).where(
        tb.c.tenant_id == tenant_id, tb.c.id.in_(ids))).scalars())
    if found != set(ids):
        raise HTTPException(400, f"one or more {what} were not found in this organisation")


def _link_ids(conn, table: str, column: str, entry_id: str) -> set[str]:
    tb = t(table)
    return set(conn.execute(select(tb.c[column]).where(tb.c.entry_id == entry_id)).scalars())


def _set_links(conn, tenant_id: str, entry_id: str, control_ids, evidence_ids) -> bool:
    """Replace the entry's control and evidence links with exactly these sets (None = leave
    alone). Returns whether anything actually changed."""
    changed = False
    for ids, table, column, what in ((control_ids, "answer_library_controls", "control_id",
                                      "controls"),
                                     (evidence_ids, "answer_library_evidence", "evidence_id",
                                      "evidence items")):
        if ids is None:
            continue
        wanted = list(dict.fromkeys(ids))
        _ids_in_tenant(conn, "controls" if column == "control_id" else "evidence",
                       tenant_id, wanted, what)
        if set(wanted) == _link_ids(conn, table, column, entry_id):
            continue
        tb = t(table)
        conn.execute(sqldelete(tb).where(tb.c.entry_id == entry_id))
        if wanted:
            conn.execute(insert(tb), [{"tenant_id": tenant_id, "entry_id": entry_id, column: x}
                                      for x in wanted])
        changed = True
    return changed


def _user_names(conn, ids) -> dict[str, str]:
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    u = t("users")
    return {r["id"]: (r["full_name"] or r["email"]) for r in conn.execute(
        select(u.c.id, u.c.full_name, u.c.email).where(u.c.id.in_(ids))).mappings()}


def _detail(conn, row: dict) -> dict:
    lc, c = t("answer_library_controls"), t("controls")
    controls = [dict(x) for x in conn.execute(
        select(c.c.id, c.c.code, c.c.statement)
        .join(lc, lc.c.control_id == c.c.id)
        .where(lc.c.entry_id == row["id"]).order_by(c.c.code)).mappings()]
    le, ev = t("answer_library_evidence"), t("evidence")
    evidence = [dict(x) for x in conn.execute(
        select(ev.c.id, ev.c.title, ev.c.evidence_type, ev.c.valid_until)
        .join(le, le.c.evidence_id == ev.c.id)
        .where(le.c.entry_id == row["id"]).order_by(ev.c.title)).mappings()]
    source = None
    if row["source_assessment_id"]:
        a, q = t("assessments"), t("questions")
        aud = conn.execute(select(a.c.id, a.c.title, a.c.bank_name).where(
            a.c.id == row["source_assessment_id"], a.c.tenant_id == row["tenant_id"])
        ).mappings().first()
        num = conn.execute(select(q.c.number).where(
            q.c.id == row["source_question_id"], q.c.tenant_id == row["tenant_id"])).scalar() \
            if row["source_question_id"] else None
        if aud:
            source = {"assessment_id": aud["id"], "assessment_title": aud["title"],
                      "bank_name": aud["bank_name"], "question_number": num}
    names = _user_names(conn, [row["approved_by_user_id"], row["created_by_user_id"]])
    return {**row, "controls": controls, "evidence": evidence, "source": source,
            "approved_by_name": names.get(row["approved_by_user_id"]),
            "created_by_name": names.get(row["created_by_user_id"])}


def _summaries(conn, rows: list[dict]) -> list[dict]:
    """List view: controls and evidence counts in grouped queries, not one query per row."""
    if not rows:
        return []
    ids = [r["id"] for r in rows]
    lc, c, le = t("answer_library_controls"), t("controls"), t("answer_library_evidence")
    controls: dict[str, list[dict]] = {}
    for r in conn.execute(select(lc.c.entry_id, c.c.id, c.c.code)
                          .join(c, c.c.id == lc.c.control_id)
                          .where(lc.c.entry_id.in_(ids)).order_by(c.c.code)).mappings():
        controls.setdefault(r["entry_id"], []).append({"id": r["id"], "code": r["code"]})
    ecount = dict(conn.execute(select(le.c.entry_id, func.count())
                               .where(le.c.entry_id.in_(ids)).group_by(le.c.entry_id)).all())
    names = _user_names(conn, [r["approved_by_user_id"] for r in rows])
    return [{**r, "controls": controls.get(r["id"], []),
             "evidence_count": ecount.get(r["id"], 0),
             "approved_by_name": names.get(r["approved_by_user_id"])} for r in rows]


def _check_value(value: str, na_justification: str | None) -> None:
    if value not in VALUES:
        raise HTTPException(400, f"response_value must be one of: {', '.join(VALUES)}")
    if value == "na" and not (na_justification or "").strip():
        raise HTTPException(400, "an N/A answer needs a justification")


def _clean(text: str | None) -> str | None:
    text = (text or "").strip()
    return text or None


# --------------------------------------------------------------- models

class EntryIn(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    question_text: str = Field(min_length=1, max_length=2000)
    response_value: str  # yes | partial | no | na
    answer_text: Optional[str] = Field(default=None, max_length=8000)
    na_justification: Optional[str] = Field(default=None, max_length=2000)
    source_note: Optional[str] = Field(default=None, max_length=500)
    control_ids: list[str] = []
    evidence_ids: list[str] = []


class EntryPatch(StrictModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    question_text: Optional[str] = Field(default=None, min_length=1, max_length=2000)
    response_value: Optional[str] = None
    answer_text: Optional[str] = Field(default=None, max_length=8000)
    na_justification: Optional[str] = Field(default=None, max_length=2000)
    source_note: Optional[str] = Field(default=None, max_length=500)
    control_ids: Optional[list[str]] = None
    evidence_ids: Optional[list[str]] = None


class ApplyIn(StrictModel):
    entry_id: str


# --------------------------------------------------------------- library routes

@router.get("")
def list_entries(status: str | None = Query(None), q: str | None = Query(None, max_length=200),
                 user: Principal = Depends(require("answer_library", "view")),
                 conn=Depends(get_conn)):
    e = t("answer_library_entries")
    stmt = select(e).where(e.c.tenant_id == user.tenant_id)
    if status:
        if status not in STATUSES:
            raise HTTPException(400, f"status must be one of: {', '.join(STATUSES)}")
        stmt = stmt.where(e.c.status == status)
    if q and q.strip():
        needle = f"%{q.strip().lower()}%"
        stmt = stmt.where(func.lower(e.c.title).like(needle)
                          | func.lower(e.c.question_text).like(needle)
                          | func.lower(func.coalesce(e.c.answer_text, "")).like(needle))
    rows = [dict(r) for r in conn.execute(stmt.order_by(e.c.updated_at.desc(), e.c.id)).mappings()]
    return _summaries(conn, rows)


@router.get("/suggest")
def suggest(question: str = Query(..., min_length=1, max_length=2000),
            user: Principal = Depends(require("answer_library", "view")),
            conn=Depends(get_conn)):
    """APPROVED entries that answer this question: exact normalised text first, then token
    overlap. Drafts and retired entries are never suggested."""
    target = norm_question(question)
    if not target:
        return []
    qtoks = toks(question)
    e, le = t("answer_library_entries"), t("answer_library_evidence")
    approved = [dict(r) for r in conn.execute(select(e).where(
        e.c.tenant_id == user.tenant_id, e.c.status == "APPROVED")).mappings()]
    scored = []
    for r in approved:
        if r["question_norm"] == target:
            score, match = 1.0, "exact"
        else:
            # Capped below 1.0: wordings that differ only in stop words tokenise identically,
            # and must still rank (and be labelled) below a true exact match.
            score, match = min(round(_jaccard(qtoks, toks(r["question_text"])), 3), 0.99), "close"
            if score < SUGGEST_THRESHOLD:
                continue
        scored.append({**r, "score": score, "match": match})
    scored.sort(key=lambda r: (-r["score"], r["title"].lower()))
    top = scored[:SUGGEST_LIMIT]
    if top:
        ecount = dict(conn.execute(select(le.c.entry_id, func.count()).where(
            le.c.entry_id.in_([r["id"] for r in top])).group_by(le.c.entry_id)).all())
        top = [{**r, "evidence_count": ecount.get(r["id"], 0)} for r in top]
    return top


@router.post("", status_code=201)
def create_entry(body: EntryIn, user: Principal = Depends(require("answer_library", "edit"))):
    _check_value(body.response_value, body.na_justification)
    if not body.title.strip() or not body.question_text.strip():
        raise HTTPException(400, "title and question are required")
    rid, now = str(uuid.uuid4()), now_iso()
    try:
        with engine.begin() as conn:
            conn.execute(insert(t("answer_library_entries")).values(
                id=rid, tenant_id=user.tenant_id, title=body.title.strip(),
                question_text=body.question_text.strip(),
                question_norm=norm_question(body.question_text),
                response_value=body.response_value, answer_text=_clean(body.answer_text),
                na_justification=_clean(body.na_justification) if body.response_value == "na" else None,
                source_note=_clean(body.source_note),
                status="DRAFT", created_by_user_id=user.user_id, created_at=now, updated_at=now))
            _set_links(conn, user.tenant_id, rid, body.control_ids, body.evidence_ids)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"answer library create failed: {e}")
        raise HTTPException(500, "could not create the library entry — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="answer_library.created", entity_type="answer_library_entry",
                 entity_id=rid, detail={"title": body.title.strip()})
    return {"id": rid, "status": "DRAFT"}


@router.get("/{entry_id}")
def entry_detail(entry_id: str, user: Principal = Depends(require("answer_library", "view")),
                 conn=Depends(get_conn)):
    return _detail(conn, _entry(conn, user.tenant_id, entry_id))


@router.patch("/{entry_id}")
def update_entry(entry_id: str, body: EntryPatch,
                 user: Principal = Depends(require("answer_library", "edit"))):
    sent = body.model_fields_set
    try:
        with engine.begin() as conn:
            row = _entry(conn, user.tenant_id, entry_id)
            if row["status"] == "RETIRED":
                raise HTTPException(409, "a retired answer cannot be edited")
            vals: dict = {}
            for f in ("title", "question_text"):
                if f in sent:
                    v = (getattr(body, f) or "").strip()
                    if not v:
                        raise HTTPException(400, f"{f.replace('_', ' ')} cannot be empty")
                    vals[f] = v
            if "question_text" in vals:
                vals["question_norm"] = norm_question(vals["question_text"])
            if "response_value" in sent and body.response_value is not None:
                vals["response_value"] = body.response_value
            for f in ("answer_text", "na_justification", "source_note"):
                if f in sent:
                    vals[f] = _clean(getattr(body, f))
            new_value = vals.get("response_value", row["response_value"])
            if new_value != "na":
                vals["na_justification"] = None
            _check_value(new_value, vals.get("na_justification", row["na_justification"]))

            changed = sorted(k for k in _CONTENT_FIELDS if k in vals and row.get(k) != vals[k])
            if _set_links(conn, user.tenant_id, entry_id, body.control_ids, body.evidence_ids):
                changed.append("links")
            vals = {k: v for k, v in vals.items() if row.get(k) != v}
            back_to_draft = bool(changed) and row["status"] == "APPROVED"
            if back_to_draft:
                # Sumit, 6 Dec 2026: any edit to an approved answer needs approving again.
                # Audits that already applied the old wording keep it.
                vals.update(status="DRAFT", approved_by_user_id=None, approved_at=None)
            if vals or changed:
                vals["updated_at"] = now_iso()
                e = t("answer_library_entries")
                conn.execute(update(e).where(e.c.id == entry_id,
                                             e.c.tenant_id == user.tenant_id).values(**vals))
            new_status = "DRAFT" if back_to_draft else row["status"]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"answer library update failed for {entry_id}: {e}")
        raise HTTPException(500, "could not save the library entry — try again")
    if changed:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="answer_library.updated", entity_type="answer_library_entry",
                     entity_id=entry_id,
                     detail={"fields": changed, "back_to_draft": back_to_draft})
    return {"id": entry_id, "status": new_status, "changed": changed}


@router.post("/{entry_id}/approve")
def approve_entry(entry_id: str, user: Principal = Depends(require("answer_library", "edit"))):
    with engine.begin() as conn:
        row = _entry(conn, user.tenant_id, entry_id)
        if row["status"] != "DRAFT":
            raise HTTPException(409, "only a draft answer can be approved")
        now = now_iso()
        e = t("answer_library_entries")
        conn.execute(update(e).where(e.c.id == entry_id, e.c.tenant_id == user.tenant_id)
                     .values(status="APPROVED", approved_by_user_id=user.user_id,
                             approved_at=now, updated_at=now))
        webhooks.emit(conn, tenant_id=user.tenant_id, event_type="answer_library.approved",
                      data={"entry_id": entry_id, "title": row["title"]})
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="answer_library.approved", entity_type="answer_library_entry",
                 entity_id=entry_id, detail={"title": row["title"]})
    return {"id": entry_id, "status": "APPROVED"}


@router.post("/{entry_id}/retire")
def retire_entry(entry_id: str, user: Principal = Depends(require("answer_library", "edit"))):
    with engine.begin() as conn:
        row = _entry(conn, user.tenant_id, entry_id)
        if row["status"] == "RETIRED":
            raise HTTPException(409, "this answer is already retired")
        now = now_iso()
        e = t("answer_library_entries")
        conn.execute(update(e).where(e.c.id == entry_id, e.c.tenant_id == user.tenant_id)
                     .values(status="RETIRED", retired_at=now, updated_at=now))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="answer_library.retired", entity_type="answer_library_entry",
                 entity_id=entry_id, detail={"title": row["title"]})
    return {"id": entry_id, "status": "RETIRED"}


# --------------------------------------------------------------- assessment-scoped routes

@assessment_router.post("/{assessment_id}/responses/{question_id}/save-to-library",
                        status_code=201)
def save_response_to_library(assessment_id: str, question_id: str,
                             user: Principal = Depends(require("answer_library", "edit"))):
    """Copy the answer already saved on this question into the library as a DRAFT, with the
    response's evidence and the question's mapped control."""
    _also_require(user, "audits", "view")
    from api.routers.assessments import _best_controls

    try:
        with engine.begin() as conn:
            a = _assessment(conn, user.tenant_id, assessment_id)
            ques = _question_in_assessment(conn, a, question_id)
            resp = t("responses")
            r = conn.execute(select(resp).where(
                resp.c.assessment_id == assessment_id, resp.c.question_id == question_id,
                resp.c.tenant_id == user.tenant_id)).mappings().first()
            if r is None or r["response_value"] is None:
                raise HTTPException(400, "answer the question before saving it to the library")
            rid, now = str(uuid.uuid4()), now_iso()
            text = ques["text"].strip()
            title = text if len(text) <= 120 else text[:117].rstrip() + "…"
            conn.execute(insert(t("answer_library_entries")).values(
                id=rid, tenant_id=user.tenant_id, title=title, question_text=text,
                question_norm=norm_question(text), response_value=r["response_value"],
                answer_text=_clean(r["comment"]),
                na_justification=r["na_justification"] if r["response_value"] == "na" else None,
                status="DRAFT", source_assessment_id=assessment_id,
                source_question_id=question_id,
                created_by_user_id=user.user_id, created_at=now, updated_at=now))
            re_ = t("response_evidence")
            ev_ids = list(conn.execute(select(re_.c.evidence_id).where(
                re_.c.response_id == r["id"])).scalars())
            best = _best_controls(conn, a["template_id"]).get(question_id)
            _set_links(conn, user.tenant_id, rid, [best["cid"]] if best else [], ev_ids)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"save to library failed for {assessment_id}/{question_id}: {e}")
        raise HTTPException(500, "could not save this answer to the library — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="answer_library.saved_from_response", entity_type="answer_library_entry",
                 entity_id=rid, detail={"assessment_id": assessment_id,
                                        "question_id": question_id, "title": title})
    return {"id": rid, "status": "DRAFT"}


@assessment_router.post("/{assessment_id}/responses/{question_id}/apply-library")
def apply_library_entry(assessment_id: str, question_id: str, body: ApplyIn,
                        user: Principal = Depends(require("audits", "edit"))):
    """Write an APPROVED library answer onto one question, overwriting what is there (Sumit,
    6 Dec 2026: no confirmation). Touches no other question, and links the entry's evidence
    without unlinking anything already attached."""
    _also_require(user, "answer_library", "view")
    try:
        with engine.begin() as conn:
            a = _assessment(conn, user.tenant_id, assessment_id)
            _question_in_assessment(conn, a, question_id)
            entry = _entry(conn, user.tenant_id, body.entry_id)
            if entry["status"] != "APPROVED":
                raise HTTPException(409, "only an approved answer can be applied")
            resp, rv = t("responses"), t("response_revisions")
            cur = conn.execute(select(resp).where(
                resp.c.assessment_id == assessment_id, resp.c.question_id == question_id,
                resp.c.tenant_id == user.tenant_id)).mappings().first()
            now = now_iso()
            values = dict(
                response_value=entry["response_value"], comment=entry["answer_text"],
                na_justification=entry["na_justification"], workflow_status="answered",
                prefilled_from_control_id=None, answer_library_entry_id=entry["id"],
                updated_by_user_id=user.user_id, updated_at=now)
            if cur is None:
                rid = str(uuid.uuid4())
                conn.execute(insert(resp).values(id=rid, tenant_id=user.tenant_id,
                                                 assessment_id=assessment_id,
                                                 question_id=question_id, **values))
                rev_no = 1
            else:
                rid = cur["id"]
                conn.execute(update(resp).where(resp.c.id == rid).values(**values))
                rev_no = (conn.execute(select(func.max(rv.c.rev_no)).where(
                    rv.c.response_id == rid)).scalar() or 0) + 1
            conn.execute(insert(rv).values(
                id=str(uuid.uuid4()), response_id=rid, rev_no=rev_no,
                response_value=entry["response_value"], comment=entry["answer_text"],
                author_user_id=user.user_id, created_at=now))
            le, re_ = t("answer_library_evidence"), t("response_evidence")
            have = set(conn.execute(select(re_.c.evidence_id).where(
                re_.c.response_id == rid)).scalars())
            new_ev = [x for x in conn.execute(select(le.c.evidence_id).where(
                le.c.entry_id == entry["id"])).scalars() if x not in have]
            if new_ev:
                conn.execute(insert(re_), [{"tenant_id": user.tenant_id, "response_id": rid,
                                            "evidence_id": x} for x in new_ev])
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"apply library entry failed for {assessment_id}/{question_id}: {e}")
        raise HTTPException(500, "could not apply that library answer — try again")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="answer_library.applied", entity_type="response", entity_id=rid,
                 detail={"assessment_id": assessment_id, "question_id": question_id,
                         "entry_id": entry["id"], "title": entry["title"],
                         "value": entry["response_value"], "rev_no": rev_no})
    return {"response_id": rid, "rev_no": rev_no, "entry_id": entry["id"],
            "evidence_linked": len(new_ev)}
