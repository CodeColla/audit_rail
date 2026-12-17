"""Training and security awareness (#31): catalogue, assignments, completion, reports.

Who may complete an assignment is the one rule here that is not a plain module permission
(Sumit's decision 1 on the issue): the assignee themselves (if their login is linked to the
`people` row), their direct manager, or a holder of `training.edit`. Nobody else, whatever else
they hold. `_relation()` is the single place that decides it, for completing, for downloading the
completion evidence, and for opening the course PDF.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import uuid
from contextlib import contextmanager
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import field_validator
from sqlalchemy import case, delete as sqldelete, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core import activity, storage, webhooks
from api.core.auth import Principal, get_current_user, get_member_or_machine
from api.core.config import settings
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import load_permissions, require
from api.core.util import IsoDate, StrictModel, now_iso, today_iso
from api.domain import training as rules

router = APIRouter(tags=["training"])

ASSIGNMENT_STATUSES = ("ASSIGNED", "OVERDUE", "COMPLETED", "WAIVED")


@contextmanager
def _guard(what: str):
    """api/CLAUDE.md: log the real exception, hand the client a generic message."""
    try:
        yield
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        logger.error(f"{what} failed: {e}")
        raise HTTPException(500, "something went wrong — try again") from e


# ── tenant-ownership and relationship helpers ───────────────────────────────────────────

def _training(conn, tenant_id: str, training_id: str) -> dict:
    tr = t("trainings")
    row = conn.execute(select(tr).where(
        tr.c.id == training_id, tr.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "training not found")
    return dict(row)


def _assignment(conn, tenant_id: str, assignment_id: str) -> dict:
    ta, tr, p = t("training_assignments"), t("trainings"), t("people")
    row = conn.execute(
        select(ta, tr.c.title, tr.c.cadence_months, tr.c.status.label("training_status"),
               p.c.full_name, p.c.manager_id, p.c.user_id.label("person_user_id"))
        .join(tr, (tr.c.id == ta.c.training_id) & (tr.c.tenant_id == ta.c.tenant_id))
        .join(p, (p.c.id == ta.c.person_id) & (p.c.tenant_id == ta.c.tenant_id))
        .where(ta.c.id == assignment_id, ta.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "assignment not found")
    return dict(row)


def _me(conn, user: Principal) -> dict | None:
    """The caller's own `people` row, if their login is linked to one. API tokens act for an
    integration, not a person, so they never count as anyone's self or manager."""
    if user.kind != "member" or not user.user_id:
        return None
    p = t("people")
    row = conn.execute(select(p.c.id, p.c.full_name, p.c.department).where(
        p.c.tenant_id == user.tenant_id, p.c.user_id == user.user_id)).mappings().first()
    return dict(row) if row else None


def _relation(perms: set, me: dict | None, a: dict) -> str | None:
    """'editor' | 'self' | 'manager' | None — see the module docstring."""
    if ("training", "edit") in perms:
        return "editor"
    if me and a["person_id"] == me["id"]:
        return "self"
    if me and a.get("manager_id") and a["manager_id"] == me["id"]:
        return "manager"
    return None


def _norm(vals: dict) -> dict:
    return {k: (v.strip() or None) if isinstance(v, str) else v for k, v in vals.items()}


def _check_url(url: str | None) -> None:
    if url and not (url.lower().startswith("http://") or url.lower().startswith("https://")):
        raise HTTPException(400, "the content link must start with http:// or https://")


def _check_owner(conn, tenant_id: str, owner_person_id: str | None) -> None:
    if owner_person_id is None:
        return
    p = t("people")
    if conn.execute(select(p.c.id).where(p.c.id == owner_person_id,
                                         p.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, "owner not found in this organisation")


def _completion_date(value: str | None) -> str:
    today = today_iso()
    if not value or not value.strip():
        return today
    try:
        d = dt.date.fromisoformat(value.strip()[:10])
    except ValueError:
        raise HTTPException(400, "completed on must be a date (YYYY-MM-DD)")
    if d.isoformat() > today:
        raise HTTPException(400, "completed on cannot be in the future")
    return d.isoformat()


def _serve(storage_key: str, name: str | None, mime: str | None, disposition: str):
    path = storage.path_for(storage_key)
    if not path.exists():
        raise HTTPException(410, "file missing from vault")
    safe = (name or "file").replace('"', "")
    return FileResponse(path, media_type=mime or "application/octet-stream",
                        headers={"Content-Disposition": f'{disposition}; filename="{safe}"'})


# ── catalogue ───────────────────────────────────────────────────────────────────────────

def _valid_cadence(v: int | None) -> int | None:
    if v is not None and not (1 <= v <= 120):
        raise ValueError("repeat every 1 to 120 months, or leave empty for a one-off")
    return v


class TrainingIn(StrictModel):
    title: str
    description: str | None = None
    cadence_months: int | None = None
    owner_person_id: str | None = None
    content_url: str | None = None

    _cadence = field_validator("cadence_months")(classmethod(lambda cls, v: _valid_cadence(v)))


class TrainingPatch(StrictModel):
    title: str | None = None
    description: str | None = None
    cadence_months: int | None = None
    owner_person_id: str | None = None
    content_url: str | None = None

    _cadence = field_validator("cadence_months")(classmethod(lambda cls, v: _valid_cadence(v)))


def _counts(conn, tenant_id: str) -> dict[str, dict]:
    ta = t("training_assignments")
    out: dict[str, dict] = {}
    for tid_, status, n in conn.execute(
            select(ta.c.training_id, ta.c.status, func.count())
            .where(ta.c.tenant_id == tenant_id)
            .group_by(ta.c.training_id, ta.c.status)).all():
        c = out.setdefault(tid_, {s.lower(): 0 for s in ASSIGNMENT_STATUSES})
        c[status.lower()] = n
    return out


def _people_done(conn, tenant_id: str) -> dict[str, tuple[int, int]]:
    """training_id -> (people up to date, people who owe it) for the catalogue's Completed bar.

    Counted per person, not per assignment: completing a recurring training opens next cycle's
    assignment at once, and counting that as "not done" would make finishing look like falling
    behind. A person is up to date when their latest closed assignment is COMPLETED, nothing of
    theirs is OVERDUE, and every open one is due after that completion's due date (i.e. it is the
    next cycle). Someone whose only record is a waiver does not owe it this cycle.
    """
    ta = t("training_assignments")
    per: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for tr_id, person_id, status, due in conn.execute(
            select(ta.c.training_id, ta.c.person_id, ta.c.status, ta.c.due_at)
            .where(ta.c.tenant_id == tenant_id)).all():
        per.setdefault((tr_id, person_id), []).append((status, (due or "")[:10]))
    out: dict[str, list[int]] = {}
    for (tr_id, _person), rows in per.items():
        open_ = [d for st, d in rows if st in rules.OPEN_STATUSES]
        closed = sorted(((d, st) for st, d in rows if st not in rules.OPEN_STATUSES), reverse=True)
        c = out.setdefault(tr_id, [0, 0])
        if not open_ and closed and closed[0][1] == "WAIVED":
            continue
        c[1] += 1
        if (closed and closed[0][1] == "COMPLETED"
                and not any(st == "OVERDUE" for st, _d in rows)
                and all(d > closed[0][0] for d in open_)):
            c[0] += 1
    return {k: (v[0], v[1]) for k, v in out.items()}


def _training_out(row: dict, counts: dict | None, files: dict | None = None,
                  people: tuple[int, int] | None = None) -> dict:
    c = counts or {s.lower(): 0 for s in ASSIGNMENT_STATUSES}
    done, owed = people or (0, 0)
    return {**row, "has_pdf": row.get("content_file_id") is not None,
            "content_file_name": (files or {}).get(row.get("content_file_id")),
            "counts": {**c, "open": c["assigned"] + c["overdue"],
                       "people_done": done, "people_owed": owed}}


@router.get("/trainings")
def list_trainings(user: Principal = Depends(require("training", "view")), conn=Depends(get_conn)):
    tr, p = t("trainings"), t("people")
    rows = conn.execute(
        select(tr, p.c.full_name.label("owner_name"))
        .select_from(tr.outerjoin(p, (p.c.id == tr.c.owner_person_id)
                                  & (p.c.tenant_id == tr.c.tenant_id)))
        .where(tr.c.tenant_id == user.tenant_id)
        .order_by(case((tr.c.status == "ACTIVE", 0), else_=1), tr.c.title)).mappings().all()
    counts, people = _counts(conn, user.tenant_id), _people_done(conn, user.tenant_id)
    return [_training_out(dict(r), counts.get(r["id"]), people=people.get(r["id"])) for r in rows]


@router.get("/training/summary")
def training_summary(user: Principal = Depends(require("training", "view")),
                     conn=Depends(get_conn)):
    tr, ta = t("trainings"), t("training_assignments")
    year = today_iso()[:4]
    active = conn.execute(select(func.count()).where(
        tr.c.tenant_id == user.tenant_id, tr.c.status == "ACTIVE")).scalar()
    by_status = dict(conn.execute(select(ta.c.status, func.count()).where(
        ta.c.tenant_id == user.tenant_id).group_by(ta.c.status)).all())
    done_this_year = conn.execute(select(func.count()).where(
        ta.c.tenant_id == user.tenant_id, ta.c.status == "COMPLETED",
        func.substr(ta.c.completed_at, 1, 4) == year)).scalar()
    return {"active_trainings": active,
            "open_assignments": by_status.get("ASSIGNED", 0) + by_status.get("OVERDUE", 0),
            "overdue": by_status.get("OVERDUE", 0),
            "completed_this_year": done_this_year}


@router.post("/trainings", status_code=201)
def create_training(body: TrainingIn, user: Principal = Depends(require("training", "add"))):
    vals = _norm(body.model_dump())
    if not vals.get("title"):
        raise HTTPException(400, "title cannot be empty")
    _check_url(vals.get("content_url"))
    tid_, now = str(uuid.uuid4()), now_iso()
    with _guard("create training"), engine.begin() as conn:
        _check_owner(conn, user.tenant_id, vals.get("owner_person_id"))
        conn.execute(insert(t("trainings")).values(
            id=tid_, tenant_id=user.tenant_id, status="ACTIVE", created_at=now,
            updated_at=now, **vals))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="training.created",
                 entity_type="training", entity_id=tid_, detail={"title": vals["title"]})
    return {"id": tid_}


@router.get("/trainings/{training_id}")
def training_detail(training_id: str, user: Principal = Depends(require("training", "view")),
                    conn=Depends(get_conn)):
    row = _training(conn, user.tenant_id, training_id)
    p, files = t("people"), t("files")
    owner = conn.execute(select(p.c.full_name).where(
        p.c.id == row["owner_person_id"], p.c.tenant_id == user.tenant_id)).scalar() \
        if row["owner_person_id"] else None
    fname = conn.execute(select(files.c.original_name).where(
        files.c.id == row["content_file_id"], files.c.tenant_id == user.tenant_id)).scalar() \
        if row["content_file_id"] else None
    return _training_out({**row, "owner_name": owner}, _counts(conn, user.tenant_id).get(training_id),
                         {row["content_file_id"]: fname},
                         _people_done(conn, user.tenant_id).get(training_id))


@router.patch("/trainings/{training_id}")
def update_training(training_id: str, body: TrainingPatch,
                    user: Principal = Depends(require("training", "edit"))):
    vals = _norm(body.model_dump(exclude_unset=True))
    if "title" in vals and not vals["title"]:
        raise HTTPException(400, "title cannot be empty")
    _check_url(vals.get("content_url"))
    if not vals:
        return {"ok": True}
    with _guard("update training"), engine.begin() as conn:
        _training(conn, user.tenant_id, training_id)
        _check_owner(conn, user.tenant_id, vals.get("owner_person_id"))
        tr = t("trainings")
        conn.execute(update(tr).where(tr.c.id == training_id, tr.c.tenant_id == user.tenant_id)
                     .values(**vals))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="training.updated",
                 entity_type="training", entity_id=training_id, detail=vals)
    return {"ok": True}


def _set_status(training_id: str, user: Principal, status: str, action: str) -> dict:
    with _guard(action), engine.begin() as conn:
        row = _training(conn, user.tenant_id, training_id)
        if row["status"] == status:
            return {"ok": True}
        tr = t("trainings")
        conn.execute(update(tr).where(tr.c.id == training_id, tr.c.tenant_id == user.tenant_id)
                     .values(status=status))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action=action,
                 entity_type="training", entity_id=training_id)
    return {"ok": True}


@router.post("/trainings/{training_id}/retire")
def retire_training(training_id: str, user: Principal = Depends(require("training", "edit"))):
    """Stops new assignments, recurrence and overdue chasing. Open assignments can still be
    completed or waived, and the history stays."""
    return _set_status(training_id, user, "RETIRED", "training.retired")


@router.post("/trainings/{training_id}/reactivate")
def reactivate_training(training_id: str, user: Principal = Depends(require("training", "edit"))):
    return _set_status(training_id, user, "ACTIVE", "training.reactivated")


@router.delete("/trainings/{training_id}", status_code=204)
def delete_training(training_id: str, user: Principal = Depends(require("training", "delete"))):
    """Only a training nobody was ever assigned. Assignments are the completion record an
    auditor asks for, and the FK would cascade them away, so a used training is retired."""
    ta, tr, files = t("training_assignments"), t("trainings"), t("files")
    key = None
    with _guard("delete training"), engine.begin() as conn:
        row = _training(conn, user.tenant_id, training_id)
        n = conn.execute(select(func.count()).where(
            ta.c.training_id == training_id, ta.c.tenant_id == user.tenant_id)).scalar()
        if n:
            raise HTTPException(409, f"this training has {n} assignment{'' if n == 1 else 's'}; "
                                     "retire it instead so the completion record is kept")
        conn.execute(sqldelete(tr).where(tr.c.id == training_id, tr.c.tenant_id == user.tenant_id))
        if row["content_file_id"]:
            key = conn.execute(select(files.c.storage_key).where(
                files.c.id == row["content_file_id"], files.c.tenant_id == user.tenant_id)).scalar()
            conn.execute(sqldelete(files).where(files.c.id == row["content_file_id"],
                                                files.c.tenant_id == user.tenant_id))
    if key:
        storage.delete(key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="training.deleted",
                 entity_type="training", entity_id=training_id, detail={"title": row["title"]})


# ── course PDF ──────────────────────────────────────────────────────────────────────────

async def _read_upload(file: UploadFile) -> bytes:
    data = await file.read()
    if len(data) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, f"file exceeds {settings.max_upload_mb} MB limit")
    if not data:
        raise HTTPException(400, "the file is empty")
    return data


@router.post("/trainings/{training_id}/content")
async def upload_content(training_id: str, file: UploadFile = File(...),
                         user: Principal = Depends(require("training", "edit"))):
    """The course PDF. Sniffed, not trusted from the browser's Content-Type, and stored as
    application/pdf, so the download route can only ever serve a PDF."""
    data = await _read_upload(file)
    if not data.startswith(b"%PDF-"):
        raise HTTPException(400, "the course file must be a PDF")
    name = file.filename or "training.pdf"
    key, sha, size = storage.save(user.tenant_id, data, name)
    file_id, old_key = str(uuid.uuid4()), None
    tr, files, members = t("trainings"), t("files"), t("tenant_members")
    try:
        with _guard("upload training content"), engine.begin() as conn:
            row = _training(conn, user.tenant_id, training_id)
            member_id = conn.execute(select(members.c.id).where(
                members.c.tenant_id == user.tenant_id, members.c.user_id == user.user_id)).scalar() \
                if user.user_id else None
            conn.execute(insert(files).values(
                id=file_id, tenant_id=user.tenant_id, storage_key=key, original_name=name,
                mime_type="application/pdf", size_bytes=size, sha256=sha,
                uploaded_by_member_id=member_id, created_at=now_iso()))
            conn.execute(update(tr).where(tr.c.id == training_id, tr.c.tenant_id == user.tenant_id)
                         .values(content_file_id=file_id))
            if row["content_file_id"]:
                old_key = conn.execute(select(files.c.storage_key).where(
                    files.c.id == row["content_file_id"], files.c.tenant_id == user.tenant_id)).scalar()
                conn.execute(sqldelete(files).where(files.c.id == row["content_file_id"],
                                                    files.c.tenant_id == user.tenant_id))
    except HTTPException:
        storage.delete(key)
        raise
    if old_key:
        storage.delete(old_key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="training.content_uploaded", entity_type="training", entity_id=training_id,
                 detail={"file": name, "sha256": sha})
    return {"ok": True, "file_id": file_id, "sha256": sha, "size_bytes": size}


@router.delete("/trainings/{training_id}/content")
def remove_content(training_id: str, user: Principal = Depends(require("training", "edit"))):
    tr, files = t("trainings"), t("files")
    key = None
    with _guard("remove training content"), engine.begin() as conn:
        row = _training(conn, user.tenant_id, training_id)
        if not row["content_file_id"]:
            return {"ok": True}
        key = conn.execute(select(files.c.storage_key).where(
            files.c.id == row["content_file_id"], files.c.tenant_id == user.tenant_id)).scalar()
        conn.execute(update(tr).where(tr.c.id == training_id, tr.c.tenant_id == user.tenant_id)
                     .values(content_file_id=None))
        conn.execute(sqldelete(files).where(files.c.id == row["content_file_id"],
                                            files.c.tenant_id == user.tenant_id))
    if key:
        storage.delete(key)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="training.content_removed", entity_type="training", entity_id=training_id)
    return {"ok": True}


@router.get("/trainings/{training_id}/content")
def download_content(training_id: str,
                     disposition: str = Query("inline", pattern="^(attachment|inline)$"),
                     user: Principal = Depends(get_member_or_machine), conn=Depends(get_conn)):
    """Readable with `training.view`, or by anyone who owes this training or manages someone
    who does: an assignee must be able to open their course without a catalogue permission."""
    row = _training(conn, user.tenant_id, training_id)
    perms = load_permissions(user)
    if ("training", "view") not in perms:
        me = _me(conn, user)
        ta, p = t("training_assignments"), t("people")
        allowed = me is not None and conn.execute(
            select(ta.c.id).join(p, (p.c.id == ta.c.person_id) & (p.c.tenant_id == ta.c.tenant_id))
            .where(ta.c.tenant_id == user.tenant_id, ta.c.training_id == training_id,
                   (ta.c.person_id == me["id"]) | (p.c.manager_id == me["id"]))
            .limit(1)).first() is not None
        if not allowed:
            raise HTTPException(403, "You do not have permission to view Training.")
    if not row["content_file_id"]:
        raise HTTPException(404, "this training has no PDF")
    files = t("files")
    f = conn.execute(select(files.c.storage_key, files.c.original_name).where(
        files.c.id == row["content_file_id"], files.c.tenant_id == user.tenant_id)).mappings().first()
    if f is None:
        raise HTTPException(404, "this training has no PDF")
    return _serve(f["storage_key"], f["original_name"], "application/pdf", disposition)


# ── assigning ───────────────────────────────────────────────────────────────────────────

class AssignIn(StrictModel):
    person_ids: list[str] | None = None
    department: str | None = None
    all_active: bool = False
    due_at: IsoDate = None


@router.post("/trainings/{training_id}/assign", status_code=201)
def assign_training(training_id: str, body: AssignIn,
                    user: Principal = Depends(require("training", "edit"))):
    modes = [bool(body.person_ids), bool((body.department or "").strip()), body.all_active]
    if sum(modes) != 1:
        raise HTTPException(400, "choose exactly one of: selected people, a department, or "
                                 "everyone active")
    if not body.due_at:
        raise HTTPException(400, "a due date is required")
    due_at = body.due_at[:10]
    p, ta = t("people"), t("training_assignments")
    created, skipped = [], []
    with _guard("assign training"), engine.begin() as conn:
        training = _training(conn, user.tenant_id, training_id)
        if training["status"] != "ACTIVE":
            raise HTTPException(409, "this training is retired; reactivate it to assign it")
        stmt = select(p.c.id, p.c.full_name, p.c.state, p.c.contract_end_date).where(
            p.c.tenant_id == user.tenant_id)
        if body.person_ids:
            ids = list(dict.fromkeys(body.person_ids))
            stmt = stmt.where(p.c.id.in_(ids))
        elif body.department:
            stmt = stmt.where(p.c.department == body.department.strip())
        people = [dict(r) for r in conn.execute(stmt.order_by(p.c.full_name)).mappings()]
        if body.person_ids and len(people) != len(ids):
            raise HTTPException(400, "one or more people were not found in this organisation")
        open_for = set(conn.execute(select(ta.c.person_id).where(
            ta.c.tenant_id == user.tenant_id, ta.c.training_id == training_id,
            ta.c.status.in_(rules.OPEN_STATUSES))).scalars())
        for person in people:
            if not rules.is_active(person):
                skipped.append({"person_id": person["id"], "full_name": person["full_name"],
                                "reason": "inactive"})
                continue
            if person["id"] in open_for:
                skipped.append({"person_id": person["id"], "full_name": person["full_name"],
                                "reason": "already has an open assignment"})
                continue
            aid = str(uuid.uuid4())
            row = conn.execute(pg_insert(ta).values(
                id=aid, tenant_id=user.tenant_id, training_id=training_id,
                person_id=person["id"], due_at=due_at, status="ASSIGNED",
                assigned_by_user_id=user.user_id if user.kind == "member" else None,
                created_at=now_iso(), updated_at=now_iso(),
            ).on_conflict_do_nothing(index_elements=["training_id", "person_id", "due_at"])
              .returning(ta.c.id)).first()
            if row is None:
                skipped.append({"person_id": person["id"], "full_name": person["full_name"],
                                "reason": "already had this training for that due date"})
                continue
            created.append(aid)
            rules.queue_mail(conn, tenant_id=user.tenant_id, assignment_id=aid,
                             person_id=person["id"], training_title=training["title"],
                             due_at=due_at, kind="assigned")
    mode = "people" if body.person_ids else "department" if body.department else "all_active"
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="training.assigned",
                 entity_type="training", entity_id=training_id,
                 detail={"mode": mode, "department": body.department, "due_at": due_at,
                         "created": len(created), "skipped": len(skipped)})
    return {"created": len(created), "assignment_ids": created, "skipped": skipped}


# ── assignments ─────────────────────────────────────────────────────────────────────────

def _assignment_query(tenant_id: str):
    ta, tr, p, ev = (t("training_assignments"), t("trainings"), t("people"), t("evidence"))
    status_order = case((ta.c.status == "OVERDUE", 0), (ta.c.status == "ASSIGNED", 1),
                        (ta.c.status == "COMPLETED", 2), else_=3)
    return (select(ta, tr.c.title, tr.c.description, tr.c.cadence_months, tr.c.content_url,
                   (tr.c.content_file_id.isnot(None)).label("has_pdf"),
                   tr.c.status.label("training_status"), p.c.full_name, p.c.department,
                   p.c.manager_id, ev.c.title.label("evidence_title"),
                   (ev.c.file_id.isnot(None)).label("evidence_has_file"))
            .select_from(
                ta.join(tr, (tr.c.id == ta.c.training_id) & (tr.c.tenant_id == ta.c.tenant_id))
                  .join(p, (p.c.id == ta.c.person_id) & (p.c.tenant_id == ta.c.tenant_id))
                  .outerjoin(ev, (ev.c.id == ta.c.evidence_id) & (ev.c.tenant_id == ta.c.tenant_id)))
            .where(ta.c.tenant_id == tenant_id)
            .order_by(status_order, ta.c.due_at.is_(None), ta.c.due_at, p.c.full_name))


def _assignment_out(r: dict, perms: set, me: dict | None) -> dict:
    rel = _relation(perms, me, r)
    open_ = r["status"] in rules.OPEN_STATUSES
    return {**r, "relation": rel, "can_complete": bool(rel) and open_,
            "can_waive": ("training", "edit") in perms and open_,
            "next_due_at": rules.next_due_date(r["due_at"], today_iso(), r["cadence_months"])}


@router.get("/training-assignments")
def list_assignments(training_id: str | None = None,
                     status: str | None = Query(None, pattern="^(ASSIGNED|OVERDUE|COMPLETED|WAIVED|OPEN)$"),
                     department: str | None = None, person_id: str | None = None,
                     user: Principal = Depends(require("training", "view")),
                     conn=Depends(get_conn)):
    ta, p = t("training_assignments"), t("people")
    stmt = _assignment_query(user.tenant_id)
    if training_id:
        stmt = stmt.where(ta.c.training_id == training_id)
    if status == "OPEN":
        stmt = stmt.where(ta.c.status.in_(rules.OPEN_STATUSES))
    elif status:
        stmt = stmt.where(ta.c.status == status)
    if department:
        stmt = stmt.where(p.c.department == department)
    if person_id:
        stmt = stmt.where(ta.c.person_id == person_id)
    perms, me = load_permissions(user), _me(conn, user)
    return [_assignment_out(dict(r), perms, me) for r in conn.execute(stmt).mappings()]


@router.get("/people/{person_id}/trainings")
def person_trainings(person_id: str, user: Principal = Depends(require("training", "view")),
                     conn=Depends(get_conn)):
    p, ta = t("people"), t("training_assignments")
    if conn.execute(select(p.c.id).where(p.c.id == person_id,
                                         p.c.tenant_id == user.tenant_id)).first() is None:
        raise HTTPException(404, "person not found")
    perms, me = load_permissions(user), _me(conn, user)
    rows = conn.execute(_assignment_query(user.tenant_id).where(ta.c.person_id == person_id)
                        ).mappings()
    return [_assignment_out(dict(r), perms, me) for r in rows]


@router.get("/training/me")
def my_training(user: Principal = Depends(get_current_user), conn=Depends(get_conn)):
    """The caller's own assignments, and their direct reports'. Needs no module permission:
    being linked to a `people` row is what makes these yours."""
    me = _me(conn, user)
    if me is None:
        return {"person": None, "mine": [], "team": []}
    ta, p = t("training_assignments"), t("people")
    perms = load_permissions(user)
    mine = conn.execute(_assignment_query(user.tenant_id).where(ta.c.person_id == me["id"])
                        ).mappings()
    team = conn.execute(_assignment_query(user.tenant_id).where(p.c.manager_id == me["id"])
                        ).mappings()
    return {"person": me,
            "mine": [_assignment_out(dict(r), perms, me) for r in mine],
            "team": [_assignment_out(dict(r), perms, me) for r in team]}


@router.post("/training-assignments/{assignment_id}/complete")
async def complete_assignment(
    assignment_id: str,
    completed_on: str | None = Form(None),
    note: str | None = Form(None),
    evidence_id: str | None = Form(None),
    file: UploadFile | None = File(None),
    user: Principal = Depends(get_member_or_machine),
):
    data = await _read_upload(file) if file is not None and file.filename else None
    completed = _completion_date(completed_on)
    note = (note or "").strip() or None
    evidence_id = (evidence_id or "").strip() or None
    if data is not None and evidence_id:
        raise HTTPException(400, "attach either an existing evidence item or a new file, not both")
    perms = load_permissions(user)
    key = None
    ta, ev, files, members = (t("training_assignments"), t("evidence"), t("files"),
                              t("tenant_members"))
    try:
        with _guard("complete training assignment"), engine.begin() as conn:
            a = _assignment(conn, user.tenant_id, assignment_id)
            me = _me(conn, user)
            relation = _relation(perms, me, a)
            if relation is None:
                raise HTTPException(403, "Only the assignee, their manager or a training editor "
                                         "can mark this training complete.")
            if a["status"] not in rules.OPEN_STATUSES:
                raise HTTPException(409, f"this assignment is already {a['status'].lower()}")
            if evidence_id:
                # Linking an existing item exposes it through this assignment's evidence route,
                # so it needs the right to see the vault in the first place.
                if ("evidence", "view") not in perms:
                    raise HTTPException(403, "Choosing existing evidence needs permission to "
                                             "view Evidence; upload a file instead.")
                if conn.execute(select(ev.c.id).where(
                        ev.c.id == evidence_id, ev.c.tenant_id == user.tenant_id)).first() is None:
                    raise HTTPException(400, "evidence not found in this organisation")
            if data is not None:
                member_id = conn.execute(select(members.c.id).where(
                    members.c.tenant_id == user.tenant_id,
                    members.c.user_id == user.user_id)).scalar() if user.user_id else None
                name = file.filename or "certificate"
                key, sha, size = storage.save(user.tenant_id, data, name)
                file_id, evidence_id = str(uuid.uuid4()), str(uuid.uuid4())
                conn.execute(insert(files).values(
                    id=file_id, tenant_id=user.tenant_id, storage_key=key, original_name=name,
                    mime_type=file.content_type, size_bytes=size, sha256=sha,
                    uploaded_by_member_id=member_id, created_at=now_iso()))
                conn.execute(insert(ev).values(
                    id=evidence_id, tenant_id=user.tenant_id,
                    title=f"{a['title']} · {a['full_name']}", evidence_type="Certificate",
                    medium="FILE", state="FULFILLED", file_id=file_id, issued_at=completed,
                    notes=note, created_by_member_id=member_id, created_at=now_iso()))
            conn.execute(update(ta).where(ta.c.id == assignment_id, ta.c.tenant_id == user.tenant_id)
                         .values(status="COMPLETED", completed_at=completed,
                                 completion_note=note, evidence_id=evidence_id,
                                 completed_by_user_id=user.user_id if user.kind == "member" else None))
            next_id = None
            nxt = rules.next_due_date(a["due_at"], completed, a["cadence_months"])
            if nxt:
                next_id = rules.open_next(conn, tenant_id=user.tenant_id,
                                          training_id=a["training_id"], person_id=a["person_id"],
                                          due_at=nxt, assigned_by_user_id=None)
            webhooks.emit(conn, tenant_id=user.tenant_id, event_type="training.completed",
                          data={"assignment_id": assignment_id, "training_id": a["training_id"],
                                "title": a["title"], "person_id": a["person_id"],
                                "completed_at": completed, "evidence_id": evidence_id})
    except HTTPException:
        if key:
            storage.delete(key)
        raise
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="training_assignment.completed", entity_type="training_assignment",
                 entity_id=assignment_id,
                 detail={"training_id": a["training_id"], "person_id": a["person_id"],
                         "completed_at": completed, "as": relation,
                         "evidence_id": evidence_id, "note": bool(note),
                         "next_assignment_id": next_id})
    return {"ok": True, "evidence_id": evidence_id, "next_assignment_id": next_id,
            "next_due_at": nxt if next_id else None}


class WaiveIn(StrictModel):
    note: str


@router.post("/training-assignments/{assignment_id}/waive")
def waive_assignment(assignment_id: str, body: WaiveIn,
                     user: Principal = Depends(require("training", "edit"))):
    note = (body.note or "").strip()
    if not note:
        raise HTTPException(400, "say why this assignment is waived")
    ta = t("training_assignments")
    with _guard("waive training assignment"), engine.begin() as conn:
        a = _assignment(conn, user.tenant_id, assignment_id)
        if a["status"] not in rules.OPEN_STATUSES:
            raise HTTPException(409, f"this assignment is already {a['status'].lower()}")
        conn.execute(update(ta).where(ta.c.id == assignment_id, ta.c.tenant_id == user.tenant_id)
                     .values(status="WAIVED", waive_note=note))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="training_assignment.waived", entity_type="training_assignment",
                 entity_id=assignment_id,
                 detail={"training_id": a["training_id"], "person_id": a["person_id"],
                         "note": note})
    return {"ok": True}


@router.get("/training-assignments/{assignment_id}/evidence")
def assignment_evidence(assignment_id: str,
                        disposition: str = Query("attachment", pattern="^(attachment|inline)$"),
                        user: Principal = Depends(get_member_or_machine), conn=Depends(get_conn)):
    a = _assignment(conn, user.tenant_id, assignment_id)
    perms = load_permissions(user)
    if ("training", "view") not in perms and _relation(perms, _me(conn, user), a) is None:
        raise HTTPException(403, "You do not have permission to view Training.")
    if not a["evidence_id"]:
        raise HTTPException(404, "no evidence file on this assignment")
    ev, files = t("evidence"), t("files")
    f = conn.execute(
        select(files.c.storage_key, files.c.original_name, files.c.mime_type)
        .join(ev, (ev.c.file_id == files.c.id) & (ev.c.tenant_id == files.c.tenant_id))
        .where(ev.c.id == a["evidence_id"], ev.c.tenant_id == user.tenant_id)).mappings().first()
    if f is None:
        raise HTTPException(404, "no evidence file on this assignment")
    return _serve(f["storage_key"], f["original_name"], f["mime_type"], disposition)


# ── completion report ───────────────────────────────────────────────────────────────────

REPORT_COLUMNS = ["training", "person", "department", "due_on", "completed_on", "status",
                  "evidence", "completion_note", "waive_note"]


def _report_rows(conn, tenant_id: str, training_id: str | None) -> list[dict]:
    ta = t("training_assignments")
    stmt = _assignment_query(tenant_id)
    if training_id:
        _training(conn, tenant_id, training_id)
        stmt = stmt.where(ta.c.training_id == training_id)
    rows = [dict(r) for r in conn.execute(stmt).mappings()]
    rows.sort(key=lambda r: (r["title"].lower(), r["full_name"].lower()))
    return [{"training": r["title"], "person": r["full_name"], "department": r["department"] or "",
             "due_on": (r["due_at"] or "")[:10], "completed_on": (r["completed_at"] or "")[:10],
             "status": r["status"].lower(), "evidence": r["evidence_title"] or "",
             "completion_note": r["completion_note"] or "", "waive_note": r["waive_note"] or ""}
            for r in rows]


def _csv_cell(v: str) -> str:
    # A cell starting with one of these is run as a formula by Excel (CSV injection).
    return "'" + v if v and v[0] in "=+-@\t\r" else v


@router.get("/training/report.csv")
def report_csv(training_id: str | None = None,
               user: Principal = Depends(require("training", "view")), conn=Depends(get_conn)):
    rows = _report_rows(conn, user.tenant_id, training_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(REPORT_COLUMNS)
    for r in rows:
        w.writerow([_csv_cell(str(r[c])) for c in REPORT_COLUMNS])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="training.report_exported", entity_type="training",
                 entity_id=training_id, detail={"format": "csv", "rows": len(rows)})
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":
                             f'attachment; filename="training-completion-{today_iso()}.csv"'})


def _md(v: str) -> str:
    return (v or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ") or "—"


@router.get("/training/report.pdf")
def report_pdf(training_id: str | None = None,
               user: Principal = Depends(require("training", "view")), conn=Depends(get_conn)):
    from api.rendering import branding, render
    rows = _report_rows(conn, user.tenant_id, training_id)
    by_training: dict[str, list[dict]] = {}
    for r in rows:
        by_training.setdefault(r["training"], []).append(r)
    parts = [f"Generated {today_iso()}. One row per assignment.", ""]
    if not rows:
        parts.append("No assignments yet.")
    for title, items in by_training.items():
        done = sum(1 for i in items if i["status"] == "completed")
        required = sum(1 for i in items if i["status"] != "waived")
        parts += [f"## {_md(title)}", "", f"{done} of {required} completed.", "",
                  "| Person | Department | Due | Completed | Status | Evidence |",
                  "|---|---|---|---|---|---|"]
        parts += [f"| {_md(i['person'])} | {_md(i['department'])} | {_md(i['due_on'])} | "
                  f"{_md(i['completed_on'])} | {_md(i['status'])} | {_md(i['evidence'])} |"
                  for i in items]
        parts.append("")
    lh = branding.letterhead(conn, user.tenant_id)
    pdf, _engine = render.render_pdf(
        title="Training completion report", body_md="\n".join(parts),
        classification="INTERNAL", version_label=today_iso(), status="REPORT",
        org=lh["org"], logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"],
        logo_h=lh["height"])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="training.report_exported", entity_type="training",
                 entity_id=training_id, detail={"format": "pdf", "rows": len(rows)})
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition":
                             f'attachment; filename="training-completion-{today_iso()}.pdf"'})
