"""#86 — the organisation's ISMS scope & SoA profile, its rules, presets and SoA proposals.

Gated on the existing `soa` module (Decision 5): declaring what is in scope is the same ISMS
sign-off as the Statement of Applicability, so no new module and no RBAC migration.

The flow: the profile (answers + premises) yields facts (`scope_catalog.derive`); the rules
(`scope_rules`) turn facts into a verdict per clause and control; a **proposal** snapshots those
verdicts next to the current state; a person accepts or rejects items and applies them, which
writes `applicability_statements` and `controls.applicability` in one transaction.

A proposal NEVER overwrites a person's applicability decision (Decision 5 as approved). A change to
a clause or control a person decided is a "conflict": it is shown, but cannot be accepted, and
apply re-checks the live state, so a decision made after the proposal (even one that kept the same
value) also wins. People change those targets on the SoA or Controls page. Apply also never touches
PENDING or REJECTED items, nor an item whose target changed since the proposal.
"""

from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import and_, delete, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core import activity, webhooks
from api.core.auth import Principal
from api.core.database import engine, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import StrictModel, natural_key, now_iso
from api.domain import scope_catalog as cat
from api.domain import scope_rules as rules_domain
from api.rendering.filenames import attachment
from api.routers.soa import _framework, _soa

router = APIRouter(prefix="/scope", tags=["scope"])

PRESET_FORMAT = "auditrail.scope-preset"
_PREMISE_FIELDS = ("name", "city", "country", "kind", "headcount", "in_isms_scope",
                   "it_operations", "exclusion_reason")


@contextmanager
def _guard(what: str):
    """api/CLAUDE.md: log the real error, answer a generic one."""
    try:
        yield
    except HTTPException:
        raise
    except Exception as e:                                        # noqa: BLE001
        logger.error(f"scope: {what} failed: {e}")
        raise HTTPException(500, f"could not {what} — try again")


# ─────────────────────────────────────────────────────────────── profile helpers

def _profile(conn, tenant_id: str, lock: bool = False) -> dict:
    """The tenant's profile, created NOT_STARTED on first use. Safe against two first reads."""
    sp = t("scope_profiles")
    q = select(sp).where(sp.c.tenant_id == tenant_id)
    row = conn.execute(q.with_for_update() if lock else q).mappings().first()
    if row is None:
        conn.execute(pg_insert(sp).values(id=str(uuid.uuid4()), tenant_id=tenant_id)
                     .on_conflict_do_nothing(index_elements=["tenant_id"]))
        row = conn.execute(q.with_for_update() if lock else q).mappings().first()
    return dict(row)


def _premises(conn, tenant_id: str, profile_id: str) -> list[dict]:
    pr = t("scope_premises")
    return [dict(p) for p in conn.execute(select(pr).where(
        pr.c.profile_id == profile_id, pr.c.tenant_id == tenant_id)
        .order_by(pr.c.sort_order, pr.c.name)).mappings()]


def _premise_snapshot(p: dict) -> dict:
    return {k: p.get(k) for k in _PREMISE_FIELDS}


def _latest_revision(conn, tenant_id: str, profile_id: str) -> dict | None:
    rv = t("scope_profile_revisions")
    row = conn.execute(select(rv).where(rv.c.profile_id == profile_id, rv.c.tenant_id == tenant_id)
                       .order_by(rv.c.revision_no.desc()).limit(1)).mappings().first()
    return dict(row) if row else None


def _write_revision(conn, tenant_id: str, prof: dict, premises: list[dict], user_id: str,
                    note: str | None) -> dict:
    """Append a snapshot. The caller holds the profile row lock, so revision_no is race-free."""
    rv = t("scope_profile_revisions")
    n = conn.execute(select(func.coalesce(func.max(rv.c.revision_no), 0)).where(
        rv.c.profile_id == prof["id"], rv.c.tenant_id == tenant_id)).scalar() + 1
    row = conn.execute(insert(rv).values(
        tenant_id=tenant_id, profile_id=prof["id"], revision_no=n, answers=prof["answers"] or {},
        premises=[_premise_snapshot(p) for p in premises], facts=list(prof["facts"] or []),
        scope_statement=prof["scope_statement"], exclusions_note=prof["exclusions_note"],
        status=prof["status"], changed_by_user_id=user_id, change_note=(note or "").strip() or None,
        created_at=now_iso()).returning(rv.c.seq, rv.c.revision_no, rv.c.created_at)).mappings().one()
    return dict(row)


def _save_content(conn, tenant_id: str, prof: dict, user_id: str, *, answers: dict,
                  premises: list[dict], scope_statement: str | None, exclusions_note: str | None,
                  preset_key: str | None, note: str | None) -> tuple[dict, dict | None]:
    """Replace answers + premises atomically, recompute facts, append a revision. A save that
    changes nothing writes nothing. Editing a CONFIRMED profile sends it back to DRAFT: the
    confirmation was of the old content."""
    pr, sp = t("scope_premises"), t("scope_profiles")
    current = _premises(conn, tenant_id, prof["id"])
    same = (answers == (prof["answers"] or {})
            and [_premise_snapshot(p) for p in premises] == [_premise_snapshot(p) for p in current]
            and scope_statement == prof["scope_statement"]
            and exclusions_note == prof["exclusions_note"]
            and prof["status"] != "NOT_STARTED")
    if same:
        return prof, None
    keep = {p["id"] for p in current}
    conn.execute(delete(pr).where(pr.c.profile_id == prof["id"], pr.c.tenant_id == tenant_id))
    now = now_iso()
    rows = [{"id": p["id"] if p.get("id") in keep else str(uuid.uuid4()), "tenant_id": tenant_id,
             "profile_id": prof["id"], "sort_order": i, "created_at": now, "updated_at": now,
             **_premise_snapshot(p)} for i, p in enumerate(premises)]
    if rows:
        conn.execute(insert(pr), rows)
    facts, _known = cat.derive(answers, premises)
    vals = {"answers": answers, "facts": sorted(facts), "scope_statement": scope_statement,
            "exclusions_note": exclusions_note, "status": "DRAFT", "updated_by_user_id": user_id}
    if preset_key is not None:
        vals["preset_key"] = preset_key
    conn.execute(update(sp).where(sp.c.id == prof["id"], sp.c.tenant_id == tenant_id).values(**vals))
    prof = {**prof, **vals}
    rev = _write_revision(conn, tenant_id, prof, rows, user_id, note)
    webhooks.emit(conn, tenant_id=tenant_id, event_type="scope_profile.updated", data={
        "profile_id": prof["id"], "revision_no": rev["revision_no"], "status": prof["status"],
        "facts": prof["facts"]})
    return prof, rev


def _profile_out(conn, tenant_id: str, prof: dict) -> dict:
    premises = _premises(conn, tenant_id, prof["id"])
    facts, known = cat.derive(prof["answers"] or {}, premises)
    rev = _latest_revision(conn, tenant_id, prof["id"])
    unanswered = [q.key for q in cat.QUESTIONS
                  if q.kind != "text" and q.key not in (prof["answers"] or {})]
    users = t("users")
    names = {}
    ids = {x for x in (prof["confirmed_by_user_id"], prof["updated_by_user_id"]) if x}
    if ids:
        names = dict(conn.execute(select(users.c.id, users.c.full_name).where(users.c.id.in_(ids))).all())
    return {
        "id": prof["id"], "status": prof["status"], "answers": prof["answers"] or {},
        "scope_statement": prof["scope_statement"], "exclusions_note": prof["exclusions_note"],
        "skipped_at": prof["skipped_at"], "confirmed_at": prof["confirmed_at"],
        "confirmed_by": names.get(prof["confirmed_by_user_id"]), "preset_key": prof["preset_key"],
        "updated_at": prof["updated_at"], "updated_by": names.get(prof["updated_by_user_id"]),
        "premises": [{"id": p["id"], **_premise_snapshot(p)} for p in premises],
        "facts": [{"key": f, "label": cat.fact_label(f)} for f in sorted(facts)],
        "known_facts": sorted(known),
        "unanswered": unanswered,
        "revision_no": rev["revision_no"] if rev else None,
        "revised_at": rev["created_at"] if rev else None,
        "premises_in_scope": sum(1 for p in premises if p["in_isms_scope"]),
        "premises_total": len(premises),
    }


# ─────────────────────────────────────────────────────────────── catalogue & profile

@router.get("/catalog")
def get_catalog(user: Principal = Depends(require("soa", "view"))):
    return cat.catalog()


@router.get("/frameworks")
def list_frameworks(user: Principal = Depends(require("soa", "view"))):
    """The frameworks a proposal can target. Here, not on /frameworks, because that list is
    gated on controls.view and an SoA holder may not have it."""
    fw, sop, soa = t("frameworks"), t("soa_proposals"), t("statements_of_applicability")
    with engine.begin() as conn:
        rows = conn.execute(select(fw.c.id, fw.c.code, fw.c.name, fw.c.version).where(
            fw.c.tenant_id == user.tenant_id).order_by(fw.c.name)).mappings().all()
        open_by_fw = dict(conn.execute(select(soa.c.framework_id, sop.c.id).join(sop, and_(
            sop.c.soa_id == soa.c.id, sop.c.tenant_id == soa.c.tenant_id)).where(
            soa.c.tenant_id == user.tenant_id, sop.c.status == "OPEN")).all())
    return [{**dict(r), "open_proposal_id": open_by_fw.get(r["id"])} for r in rows]


@router.get("/profile")
def get_profile(user: Principal = Depends(require("soa", "view"))):
    with _guard("load the scope profile"), engine.begin() as conn:
        return _profile_out(conn, user.tenant_id, _profile(conn, user.tenant_id))


class ProfileIn(StrictModel):
    answers: dict = {}
    premises: list = []
    scope_statement: str | None = None
    exclusions_note: str | None = None
    change_note: str | None = None
    preset_key: str | None = None


def _text(v: str | None, limit: int = 4000) -> str | None:
    v = (v or "").strip()
    if len(v) > limit:
        raise HTTPException(400, f"text is limited to {limit} characters")
    return v or None


def _check_preset_key(conn, tenant_id: str, key: str | None) -> None:
    if key is None:
        return
    if key.startswith("builtin:") and key[8:] in cat.BUILTIN_PRESETS:
        return
    sp = t("scope_presets")
    if conn.execute(select(sp.c.id).where(sp.c.id == key, sp.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(400, "preset_key names no preset of this organisation")


@router.put("/profile")
def save_profile(body: ProfileIn, user: Principal = Depends(require("soa", "edit"))):
    answers = cat.validate_answers(body.answers)
    premises = cat.validate_premises(body.premises)
    statement, exclusions = _text(body.scope_statement), _text(body.exclusions_note)
    with _guard("save the scope profile"), engine.begin() as conn:
        _check_preset_key(conn, user.tenant_id, body.preset_key)
        prof = _profile(conn, user.tenant_id, lock=True)
        prof, rev = _save_content(conn, user.tenant_id, prof, user.user_id, answers=answers,
                                  premises=premises, scope_statement=statement,
                                  exclusions_note=exclusions, preset_key=body.preset_key,
                                  note=_text(body.change_note, 500))
        out = _profile_out(conn, user.tenant_id, prof)
    if rev:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="scope.profile_updated", entity_type="scope_profile", entity_id=prof["id"],
                     detail={"revision_no": rev["revision_no"], "facts": [f["key"] for f in out["facts"]],
                             "premises": len(premises)})
    return {**out, "changed": rev is not None}


@router.post("/profile/skip")
def skip_onboarding(user: Principal = Depends(require("soa", "edit"))):
    """"Skip for now" in onboarding, or "Not now" on the Dashboard card. Changes no content."""
    sp = t("scope_profiles")
    with _guard("skip the scope step"), engine.begin() as conn:
        prof = _profile(conn, user.tenant_id, lock=True)
        if prof["skipped_at"] is None:
            conn.execute(update(sp).where(sp.c.id == prof["id"], sp.c.tenant_id == user.tenant_id)
                         .values(skipped_at=now_iso()))
        out = _profile_out(conn, user.tenant_id, _profile(conn, user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.onboarding_skipped",
                 entity_type="scope_profile", entity_id=prof["id"])
    return out


@router.post("/profile/confirm")
def confirm_profile(user: Principal = Depends(require("soa", "edit"))):
    sp = t("scope_profiles")
    with _guard("confirm the scope profile"), engine.begin() as conn:
        prof = _profile(conn, user.tenant_id, lock=True)
        if _latest_revision(conn, user.tenant_id, prof["id"]) is None:
            raise HTTPException(409, "save the scope profile before confirming it")
        if prof["status"] == "CONFIRMED":
            return _profile_out(conn, user.tenant_id, prof)
        now = now_iso()
        vals = {"status": "CONFIRMED", "confirmed_at": now, "confirmed_by_user_id": user.user_id}
        conn.execute(update(sp).where(sp.c.id == prof["id"], sp.c.tenant_id == user.tenant_id).values(**vals))
        prof = {**prof, **vals}
        rev = _write_revision(conn, user.tenant_id, prof, _premises(conn, user.tenant_id, prof["id"]),
                              user.user_id, "Confirmed")
        webhooks.emit(conn, tenant_id=user.tenant_id, event_type="scope_profile.updated", data={
            "profile_id": prof["id"], "revision_no": rev["revision_no"], "status": "CONFIRMED",
            "facts": list(prof["facts"] or [])})
        out = _profile_out(conn, user.tenant_id, prof)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.profile_confirmed",
                 entity_type="scope_profile", entity_id=prof["id"],
                 detail={"revision_no": rev["revision_no"]})
    return out


def _revision_rows(conn, tenant_id: str, profile_id: str) -> list[dict]:
    rv, users = t("scope_profile_revisions"), t("users")
    return [dict(r) for r in conn.execute(
        select(rv, users.c.full_name.label("changed_by"))
        .outerjoin(users, users.c.id == rv.c.changed_by_user_id)
        .where(rv.c.profile_id == profile_id, rv.c.tenant_id == tenant_id)
        .order_by(rv.c.revision_no)).mappings()]


def _diff(before: dict | None, after: dict) -> dict:
    """What a revision changed against the one before it."""
    b_ans, a_ans = (before or {}).get("answers") or {}, after["answers"] or {}
    answers = [{"key": k, "label": cat.BY_KEY[k].label if k in cat.BY_KEY else k,
                "before": b_ans.get(k), "after": a_ans.get(k)}
               for k in [q.key for q in cat.QUESTIONS] + sorted(set(b_ans) | set(a_ans) - set(cat.BY_KEY))
               if b_ans.get(k) != a_ans.get(k)]
    b_prem = {p["name"]: p for p in (before or {}).get("premises") or []}
    a_prem = {p["name"]: p for p in after["premises"] or []}
    b_facts, a_facts = set((before or {}).get("facts") or []), set(after["facts"] or [])
    return {
        "answers": answers,
        "premises_added": sorted(set(a_prem) - set(b_prem)),
        "premises_removed": sorted(set(b_prem) - set(a_prem)),
        "premises_changed": sorted(n for n in set(a_prem) & set(b_prem) if a_prem[n] != b_prem[n]),
        "facts_added": sorted(a_facts - b_facts), "facts_removed": sorted(b_facts - a_facts),
        "statement_changed": (before or {}).get("scope_statement") != after["scope_statement"]
                             or (before or {}).get("exclusions_note") != after["exclusions_note"],
        "status_before": (before or {}).get("status"), "status_after": after["status"],
    }


@router.get("/profile/revisions")
def list_revisions(user: Principal = Depends(require("soa", "view"))):
    with _guard("load the scope history"), engine.begin() as conn:
        prof = _profile(conn, user.tenant_id)
        rows = _revision_rows(conn, user.tenant_id, prof["id"])
    out, prev = [], None
    for r in rows:
        d = _diff(prev, r)
        out.append({"revision_no": r["revision_no"], "created_at": r["created_at"],
                    "changed_by": r["changed_by"], "change_note": r["change_note"],
                    "status": r["status"], "answers_changed": len(d["answers"]),
                    "premises_changed": len(d["premises_added"]) + len(d["premises_removed"])
                    + len(d["premises_changed"]),
                    "facts_added": d["facts_added"], "facts_removed": d["facts_removed"]})
        prev = r
    return list(reversed(out))


@router.get("/profile/revisions/{revision_no}")
def get_revision(revision_no: int, user: Principal = Depends(require("soa", "view"))):
    with _guard("load the scope revision"), engine.begin() as conn:
        prof = _profile(conn, user.tenant_id)
        rows = _revision_rows(conn, user.tenant_id, prof["id"])
    by_no = {r["revision_no"]: r for r in rows}
    r = by_no.get(revision_no)
    if r is None:
        raise HTTPException(404, "revision not found")
    return {"revision_no": r["revision_no"], "created_at": r["created_at"],
            "changed_by": r["changed_by"], "change_note": r["change_note"], "status": r["status"],
            "answers": r["answers"], "premises": r["premises"], "facts": r["facts"],
            "scope_statement": r["scope_statement"], "exclusions_note": r["exclusions_note"],
            "diff": _diff(by_no.get(revision_no - 1), r)}


# ─────────────────────────────────────────────────────────────── rules

def _rule_out(r: dict, state: dict | None) -> dict:
    verdict = None
    if state is not None:
        ok, _met = rules_domain.evaluate(r["condition"], state["facts"], state["known"])
        verdict = {True: "HOLDS", False: "FAILS", None: "NEEDS_ANSWER"}[ok]
    return {"id": r["id"], "target_kind": r["target_kind"], "framework_code": r["framework_code"],
            "target_ref": r["target_ref"], "condition": r["condition"],
            "description": rules_domain.describe(r["condition"]),
            "na_justification": r["na_justification"], "enabled": r["enabled"],
            "source": r["source"], "builtin_key": r["builtin_key"], "verdict": verdict}


def _rule(conn, tenant_id: str, rule_id: str) -> dict:
    r = t("scope_applicability_rules")
    row = conn.execute(select(r).where(r.c.id == rule_id, r.c.tenant_id == tenant_id)
                       .with_for_update()).mappings().first()
    if row is None:
        raise HTTPException(404, "rule not found")
    return dict(row)


@router.get("/rules")
def list_rules(user: Principal = Depends(require("soa", "view"))):
    r = t("scope_applicability_rules")
    with _guard("load the rules"), engine.begin() as conn:
        rules_domain.ensure_builtins(conn, user.tenant_id)
        rows = [dict(x) for x in conn.execute(select(r).where(r.c.tenant_id == user.tenant_id)).mappings()]
        state = rules_domain.profile_state(conn, user.tenant_id)
    order = {b["key"]: i for i, b in enumerate(rules_domain.BUILTIN_RULES)}
    rows.sort(key=lambda x: (x["source"] != "BUILTIN", order.get(x["builtin_key"], 0), x["created_at"]))
    return {"facts": [{"key": k, "label": v[0]} for k, v in cat.FACTS.items()],
            "rules": [_rule_out(x, state) for x in rows]}


class RuleIn(StrictModel):
    target_kind: Literal["CLAUSE", "CONTROL"]
    framework_code: str | None = None
    target_ref: str
    condition: dict
    na_justification: str
    enabled: bool = True


class RulePatch(StrictModel):
    condition: dict | None = None
    na_justification: str | None = None
    enabled: bool | None = None
    target_ref: str | None = None


def _clean_rule(body: dict) -> dict:
    kind = body.get("target_kind")
    if kind not in ("CLAUSE", "CONTROL"):
        raise HTTPException(400, "target_kind must be CLAUSE or CONTROL")
    fw = (body.get("framework_code") or "").strip() or None
    if kind == "CLAUSE" and not fw:
        raise HTTPException(400, "a clause rule needs framework_code (e.g. ISO27001-2022)")
    if kind == "CONTROL":
        fw = None
    ref = (body.get("target_ref") or "").strip()
    why = (body.get("na_justification") or "").strip()
    if not ref:
        raise HTTPException(400, "target_ref is required (a clause ref or a control code)")
    if not why:
        raise HTTPException(400, "na_justification is required: it becomes the SoA justification")
    return {"target_kind": kind, "framework_code": fw, "target_ref": ref[:100],
            "condition": rules_domain.validate_condition(body.get("condition")),
            "na_justification": why[:1000], "enabled": bool(body.get("enabled", True))}


@router.post("/rules", status_code=201)
def create_rule(body: RuleIn, user: Principal = Depends(require("soa", "edit"))):
    vals = _clean_rule(body.model_dump())
    r = t("scope_applicability_rules")
    rid = str(uuid.uuid4())
    with _guard("create the rule"), engine.begin() as conn:
        rules_domain.ensure_builtins(conn, user.tenant_id)
        now = now_iso()
        conn.execute(insert(r).values(id=rid, tenant_id=user.tenant_id, source="CUSTOM",
                                      created_by_user_id=user.user_id, created_at=now,
                                      updated_at=now, **vals))
        out = _rule_out(_rule(conn, user.tenant_id, rid), rules_domain.profile_state(conn, user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.rule_created",
                 entity_type="scope_rule", entity_id=rid,
                 detail={"target_kind": vals["target_kind"], "target_ref": vals["target_ref"]})
    return out


@router.patch("/rules/{rule_id}")
def update_rule(rule_id: str, body: RulePatch, user: Principal = Depends(require("soa", "edit"))):
    sent = body.model_dump(exclude_unset=True)
    if not sent:
        raise HTTPException(400, "nothing to update")
    r = t("scope_applicability_rules")
    with _guard("update the rule"), engine.begin() as conn:
        cur = _rule(conn, user.tenant_id, rule_id)
        if cur["source"] == "BUILTIN" and set(sent) - {"enabled", "na_justification"}:
            raise HTTPException(400, "a built-in rule can only be switched on or off, or have its "
                                     "justification reworded; add a custom rule to change the condition")
        merged = _clean_rule({**cur, **{k: v for k, v in sent.items() if v is not None}})
        vals = {k: merged[k] for k in sent if k in merged}
        conn.execute(update(r).where(r.c.id == rule_id, r.c.tenant_id == user.tenant_id).values(**vals))
        out = _rule_out(_rule(conn, user.tenant_id, rule_id), rules_domain.profile_state(conn, user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.rule_updated",
                 entity_type="scope_rule", entity_id=rule_id, detail={k: v for k, v in vals.items()})
    return out


@router.delete("/rules/{rule_id}")
def delete_rule(rule_id: str, user: Principal = Depends(require("soa", "edit"))):
    r = t("scope_applicability_rules")
    with _guard("delete the rule"), engine.begin() as conn:
        cur = _rule(conn, user.tenant_id, rule_id)
        if cur["source"] == "BUILTIN":
            raise HTTPException(400, "built-in rules cannot be deleted; switch it off instead")
        conn.execute(delete(r).where(r.c.id == rule_id, r.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.rule_deleted",
                 entity_type="scope_rule", entity_id=rule_id,
                 detail={"target_kind": cur["target_kind"], "target_ref": cur["target_ref"]})
    return {"ok": True}


def _state_or_409(conn, tenant_id: str) -> dict:
    state = rules_domain.profile_state(conn, tenant_id)
    if state is None:
        raise HTTPException(409, "save the scope profile first: there is nothing to propose from yet")
    return state


def _with_groups(items: list[dict]) -> list[dict]:
    return [{**i, "group": rules_domain.group(i)} for i in items]


def _live(conn, tenant_id: str, soa_id: str, items: list[dict]) -> list[dict]:
    """Items as they stand now: `current_set_by_human` also covers a person deciding after the
    proposal was made, so the review shows those as conflicts too."""
    clauses, controls = rules_domain.human_decided(conn, tenant_id, soa_id)
    return [{**i, "current_set_by_human": rules_domain.decided_by_person(i, clauses, controls)}
            for i in items]


@router.get("/rules/preview")
def preview(framework_id: str = Query(...), user: Principal = Depends(require("soa", "view"))):
    """What a proposal would say right now. Writes nothing (no SoA, no rule seeding)."""
    with _guard("preview the proposal"), engine.connect() as conn:
        f = _framework(conn, user.tenant_id, framework_id)
        state = _state_or_409(conn, user.tenant_id)
        soa = t("statements_of_applicability")
        soa_id = conn.execute(select(soa.c.id).where(
            soa.c.tenant_id == user.tenant_id, soa.c.framework_id == framework_id)).scalar()
        built = rules_domain.build_items(conn, user.tenant_id, f, soa_id or "", state)
        conn.rollback()
    return {"framework": {k: f[k] for k in ("id", "code", "name")},
            "summary": rules_domain.summarise(built["items"], built["needs_answers"]),
            "items": _with_groups(built["items"]), "needs_answers": built["needs_answers"]}


# ─────────────────────────────────────────────────────────────── proposals

def _proposal(conn, tenant_id: str, proposal_id: str, lock: bool = False) -> dict:
    sop = t("soa_proposals")
    q = select(sop).where(sop.c.id == proposal_id, sop.c.tenant_id == tenant_id)
    row = conn.execute(q.with_for_update() if lock else q).mappings().first()
    if row is None:
        raise HTTPException(404, "proposal not found")
    return dict(row)


def _proposal_out(conn, tenant_id: str, p: dict) -> dict:
    spi, fc, c, soa, fw = (t("soa_proposal_items"), t("framework_clauses"), t("controls"),
                           t("statements_of_applicability"), t("frameworks"))
    framework = conn.execute(select(fw.c.id, fw.c.code, fw.c.name).join(soa, and_(
        soa.c.framework_id == fw.c.id, soa.c.tenant_id == fw.c.tenant_id)).where(
        soa.c.id == p["soa_id"], soa.c.tenant_id == tenant_id)).mappings().first()
    rows = conn.execute(
        select(spi, func.coalesce(fc.c.ref, c.c.code).label("ref"),
               func.coalesce(fc.c.title, c.c.statement).label("title"),
               fc.c.sort_order.label("_order"))
        .outerjoin(fc, and_(fc.c.id == spi.c.clause_id, fc.c.tenant_id == spi.c.tenant_id))
        .outerjoin(c, and_(c.c.id == spi.c.control_id, c.c.tenant_id == spi.c.tenant_id))
        .where(spi.c.proposal_id == p["id"], spi.c.tenant_id == tenant_id)).mappings().all()
    items = sorted((dict(r) for r in rows), key=lambda r: (
        r["target_kind"] != "CLAUSE", r["_order"] if r["_order"] is not None else 0, natural_key(r["ref"])))
    items = [{k: v for k, v in i.items() if k not in ("_order", "tenant_id")} for i in items]
    if p["status"] == "OPEN":
        items = _live(conn, tenant_id, p["soa_id"], items)
    items = _with_groups(items)
    summary = dict(p["summary"] or {})
    if p["status"] == "OPEN":
        summary.update({g: sum(1 for i in items if i["group"] == g)
                        for g in ("applicable", "not_applicable", "unchanged", "conflict")})
    rv = t("scope_profile_revisions")
    rev_no = conn.execute(select(rv.c.revision_no).where(
        rv.c.seq == p["profile_revision_id"], rv.c.tenant_id == tenant_id)).scalar()
    latest = _latest_revision(conn, tenant_id, conn.execute(select(rv.c.profile_id).where(
        rv.c.seq == p["profile_revision_id"], rv.c.tenant_id == tenant_id)).scalar())
    return {"id": p["id"], "status": p["status"], "soa_id": p["soa_id"],
            "framework": dict(framework) if framework else None,
            "profile_revision_no": rev_no,
            "profile_changed_since": bool(latest and latest["revision_no"] != rev_no),
            "summary": summary, "created_at": p["created_at"], "applied_at": p["applied_at"],
            "items": items}


@router.get("/proposals")
def list_proposals(framework_id: str | None = Query(None),
                   user: Principal = Depends(require("soa", "view"))):
    sop, soa, fw = t("soa_proposals"), t("statements_of_applicability"), t("frameworks")
    q = (select(sop.c.id, sop.c.status, sop.c.summary, sop.c.created_at, sop.c.applied_at,
                fw.c.id.label("framework_id"), fw.c.code.label("framework_code"),
                fw.c.name.label("framework_name"))
         .join(soa, and_(soa.c.id == sop.c.soa_id, soa.c.tenant_id == sop.c.tenant_id))
         .join(fw, and_(fw.c.id == soa.c.framework_id, fw.c.tenant_id == soa.c.tenant_id))
         .where(sop.c.tenant_id == user.tenant_id)
         .order_by(sop.c.created_at.desc(), (sop.c.status == "OPEN").desc(), sop.c.id).limit(200))
    if framework_id:
        q = q.where(fw.c.id == framework_id)
    with engine.connect() as conn:
        return [dict(r) for r in conn.execute(q).mappings()]


@router.post("/proposals", status_code=201)
def create_proposal(framework_id: str = Query(...), user: Principal = Depends(require("soa", "edit"))):
    """Snapshot what the rules propose for this framework's SoA and the control library. Any
    OPEN proposal for the same SoA is discarded: one open proposal per SoA."""
    sop, spi, soa_t = t("soa_proposals"), t("soa_proposal_items"), t("statements_of_applicability")
    with _guard("create the proposal"), engine.begin() as conn:
        f = _framework(conn, user.tenant_id, framework_id)
        state = _state_or_409(conn, user.tenant_id)
        rules_domain.ensure_builtins(conn, user.tenant_id)
        soa = _soa(conn, user.tenant_id, f)
        conn.execute(select(soa_t.c.id).where(soa_t.c.id == soa["id"]).with_for_update())
        now = now_iso()
        conn.execute(update(sop).where(sop.c.soa_id == soa["id"], sop.c.tenant_id == user.tenant_id,
                                       sop.c.status == "OPEN").values(status="DISCARDED", discarded_at=now))
        built = rules_domain.build_items(conn, user.tenant_id, f, soa["id"], state)
        summary = {**rules_domain.summarise(built["items"], built["needs_answers"]),
                   "needs": built["needs_answers"]}
        pid = str(uuid.uuid4())
        conn.execute(insert(sop).values(id=pid, tenant_id=user.tenant_id, soa_id=soa["id"],
                                        profile_revision_id=state["revision"]["seq"], status="OPEN",
                                        summary=summary, created_by_user_id=user.user_id,
                                        created_at=now, updated_at=now))
        if built["items"]:
            conn.execute(insert(spi), [
                {"id": str(uuid.uuid4()), "tenant_id": user.tenant_id, "proposal_id": pid,
                 **{k: i[k] for k in ("target_kind", "clause_id", "control_id", "rule_id",
                                      "proposed_applicable", "proposed_justification",
                                      "current_applicable", "current_justification",
                                      "current_set_by_human")}}
                for i in built["items"]])
        out = _proposal_out(conn, user.tenant_id, _proposal(conn, user.tenant_id, pid))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="soa.proposal_created",
                 entity_type="soa_proposal", entity_id=pid,
                 detail={"framework_id": framework_id, **{k: v for k, v in summary.items() if k != "needs"}})
    return out


@router.get("/proposals/{proposal_id}")
def get_proposal(proposal_id: str, user: Principal = Depends(require("soa", "view"))):
    with _guard("load the proposal"), engine.connect() as conn:
        return _proposal_out(conn, user.tenant_id, _proposal(conn, user.tenant_id, proposal_id))


class DecideIn(StrictModel):
    decision: Literal["ACCEPTED", "REJECTED", "PENDING"]
    item_ids: list[str] | None = None
    #: every change the rules propose; a person's decision is never among them
    all_changes: bool = False


def _open(p: dict) -> None:
    if p["status"] != "OPEN":
        raise HTTPException(409, f"this proposal is {p['status'].lower()}: create a new one")


@router.post("/proposals/{proposal_id}/decide")
def decide(proposal_id: str, body: DecideIn, user: Principal = Depends(require("soa", "edit"))):
    if not body.all_changes and not body.item_ids:
        raise HTTPException(400, "name the items (item_ids) or set all_changes")
    spi = t("soa_proposal_items")
    with _guard("record the decisions"), engine.begin() as conn:
        p = _proposal(conn, user.tenant_id, proposal_id, lock=True)
        _open(p)
        items = [dict(r) for r in conn.execute(select(spi).where(
            spi.c.proposal_id == proposal_id, spi.c.tenant_id == user.tenant_id)).mappings()]
        by_id = {i["id"]: i for i in items}
        clauses_h, controls_h = rules_domain.human_decided(conn, user.tenant_id, p["soa_id"])

        def overturns_person(i: dict) -> bool:
            return (i["proposed_applicable"] != i["current_applicable"]
                    and rules_domain.decided_by_person(i, clauses_h, controls_h))

        held_back = 0
        if body.item_ids:
            missing = [i for i in body.item_ids if i not in by_id]
            if missing:
                raise HTTPException(404, "item not found in this proposal")
            chosen = [by_id[i] for i in body.item_ids]
            refused = [i for i in chosen if body.decision == "ACCEPTED" and overturns_person(i)]
            if refused:
                raise HTTPException(409, "a person decided the applicability of this clause or control, so a "
                                         "proposal never changes it: change it on the SoA or Controls page")
        else:
            # A bulk decision never reverses one already made item by item, and never takes in a
            # person's decision.
            pending = [i for i in items if i["decision"] == "PENDING"
                       and rules_domain.group(i) in ("applicable", "not_applicable")]
            chosen = [i for i in pending if not overturns_person(i)]
            held_back = len(pending) - len(chosen)
        ids = [i["id"] for i in chosen]
        if ids:
            pending = body.decision == "PENDING"
            conn.execute(update(spi).where(spi.c.id.in_(ids), spi.c.tenant_id == user.tenant_id).values(
                decision=body.decision, decided_by_user_id=None if pending else user.user_id,
                decided_at=None if pending else now_iso()))
        out = _proposal_out(conn, user.tenant_id, p)
    return {**out, "decided": len(ids), "held_back_human_decisions": held_back}


@router.post("/proposals/{proposal_id}/apply")
def apply_proposal(proposal_id: str, user: Principal = Depends(require("soa", "edit"))):
    """One transaction. Writes only ACCEPTED items that change something. Skips any whose clause or
    control changed after the proposal was made, and blocks any a person has decided by now, even
    if the value they chose is the one the proposal snapshotted."""
    spi, aps, c, sop, soa_t = (t("soa_proposal_items"), t("applicability_statements"), t("controls"),
                               t("soa_proposals"), t("statements_of_applicability"))
    applied = {"clauses": 0, "controls": 0}
    skipped: list[str] = []
    blocked: list[str] = []
    with _guard("apply the proposal"), engine.begin() as conn:
        p = _proposal(conn, user.tenant_id, proposal_id, lock=True)
        _open(p)
        accepted = [dict(r) for r in conn.execute(select(spi).where(
            spi.c.proposal_id == proposal_id, spi.c.tenant_id == user.tenant_id,
            spi.c.decision == "ACCEPTED")).mappings()]
        if not accepted:
            raise HTTPException(400, "accept at least one item before applying")
        now = now_iso()
        # Checked again here, not trusted from decide: a person may have decided since.
        human_controls = rules_domain.human_set_controls(conn, user.tenant_id)
        for it in accepted:
            if it["proposed_applicable"] == it["current_applicable"]:
                continue
            just = it["proposed_justification"]
            if it["target_kind"] == "CLAUSE":
                cur = conn.execute(select(aps).where(
                    aps.c.soa_id == p["soa_id"], aps.c.clause_id == it["clause_id"],
                    aps.c.tenant_id == user.tenant_id).with_for_update()).mappings().first()
                now_app = cur["applicable"] if cur else True
                now_just = cur["justification"] if cur else None
                if (now_app, now_just) != (it["current_applicable"], it["current_justification"]):
                    skipped.append(it["id"])
                    continue
                if it["current_set_by_human"] or (cur and cur["updated_by_user_id"]):
                    blocked.append(it["id"])
                    continue
                vals = {"applicable": it["proposed_applicable"], "justification": just,
                        "updated_at": now, "updated_by_user_id": user.user_id}
                conn.execute(pg_insert(aps).values(
                    id=str(uuid.uuid4()), tenant_id=user.tenant_id, soa_id=p["soa_id"],
                    clause_id=it["clause_id"], **vals).on_conflict_do_update(
                    index_elements=["soa_id", "clause_id"], set_=vals))
                applied["clauses"] += 1
            else:
                cur = conn.execute(select(c.c.applicability, c.c.na_justification, c.c.status).where(
                    c.c.id == it["control_id"], c.c.tenant_id == user.tenant_id)
                    .with_for_update()).mappings().first()
                if cur is None or cur["status"] != "active" or (
                        (cur["applicability"] == "applicable", cur["na_justification"])
                        != (it["current_applicable"], it["current_justification"])):
                    skipped.append(it["id"])
                    continue
                if it["current_set_by_human"] or it["control_id"] in human_controls:
                    blocked.append(it["id"])
                    continue
                vals = ({"applicability": "applicable", "na_justification": None,
                         "reactivation_trigger": None} if it["proposed_applicable"]
                        else {"applicability": "not_applicable", "na_justification": just})
                conn.execute(update(c).where(c.c.id == it["control_id"], c.c.tenant_id == user.tenant_id)
                             .values(**vals, updated_at=now))
                applied["controls"] += 1
        counts = {**applied, "skipped_changed_since": len(skipped), "blocked_human_decision": len(blocked)}
        summary = {**(p["summary"] or {}), "applied": counts}
        conn.execute(update(sop).where(sop.c.id == proposal_id, sop.c.tenant_id == user.tenant_id).values(
            status="APPLIED", applied_at=now, applied_by_user_id=user.user_id, summary=summary))
        conn.execute(update(soa_t).where(soa_t.c.id == p["soa_id"], soa_t.c.tenant_id == user.tenant_id)
                     .values(updated_at=now))
        webhooks.emit(conn, tenant_id=user.tenant_id, event_type="soa_proposal.applied", data={
            "proposal_id": proposal_id, "soa_id": p["soa_id"], **counts})
        out = _proposal_out(conn, user.tenant_id, _proposal(conn, user.tenant_id, proposal_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="soa.proposal_applied",
                 entity_type="soa_proposal", entity_id=proposal_id,
                 detail={"soa_id": p["soa_id"], **counts})
    return {**out, "applied": applied, "skipped_item_ids": skipped, "blocked_item_ids": blocked}


@router.post("/proposals/{proposal_id}/discard")
def discard_proposal(proposal_id: str, user: Principal = Depends(require("soa", "edit"))):
    sop = t("soa_proposals")
    with _guard("discard the proposal"), engine.begin() as conn:
        p = _proposal(conn, user.tenant_id, proposal_id, lock=True)
        _open(p)
        conn.execute(update(sop).where(sop.c.id == proposal_id, sop.c.tenant_id == user.tenant_id)
                     .values(status="DISCARDED", discarded_at=now_iso()))
        out = _proposal_out(conn, user.tenant_id, _proposal(conn, user.tenant_id, proposal_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="soa.proposal_discarded",
                 entity_type="soa_proposal", entity_id=proposal_id)
    return out


# ─────────────────────────────────────────────────────────────── presets

def _validate_overrides(raw) -> dict:
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict) or set(raw) - {"disabled_builtins", "custom_rules"}:
        raise HTTPException(400, "rule_overrides takes disabled_builtins and custom_rules")
    disabled = raw.get("disabled_builtins") or []
    if not isinstance(disabled, list) or any(k not in rules_domain.BUILTIN_BY_KEY for k in disabled):
        raise HTTPException(400, "rule_overrides.disabled_builtins names an unknown built-in rule")
    custom = raw.get("custom_rules") or []
    if not isinstance(custom, list) or len(custom) > 500:
        raise HTTPException(400, "rule_overrides.custom_rules must be a list (at most 500)")
    out: dict = {}
    if disabled:
        out["disabled_builtins"] = sorted(set(disabled))
    if custom:
        out["custom_rules"] = [{k: v for k, v in _clean_rule(r if isinstance(r, dict) else {}).items()
                                if k != "enabled"} for r in custom]
    return out


def _preset(conn, tenant_id: str, preset_id: str) -> dict:
    if preset_id.startswith("builtin:"):
        b = cat.BUILTIN_PRESETS.get(preset_id[8:])
        if b is None:
            raise HTTPException(404, "preset not found")
        return {"id": preset_id, "source": "BUILTIN", "rule_overrides": {}, **b}
    sp = t("scope_presets")
    row = conn.execute(select(sp).where(sp.c.id == preset_id, sp.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "preset not found")
    return {"source": "CUSTOM", **{k: row[k] for k in ("id", "name", "description", "answers", "premises",
                                                       "scope_statement", "exclusions_note",
                                                       "rule_overrides", "created_at")}}


def _preset_summary(p: dict) -> dict:
    return {"id": p["id"], "source": p["source"], "name": p["name"], "description": p.get("description"),
            "sector": (p.get("answers") or {}).get("sector"), "premises": len(p.get("premises") or []),
            "rules_overridden": bool(p.get("rule_overrides"))}


@router.get("/presets")
def list_presets(user: Principal = Depends(require("soa", "view"))):
    sp = t("scope_presets")
    with engine.connect() as conn:
        own = [_preset(conn, user.tenant_id, r) for r in conn.execute(select(sp.c.id).where(
            sp.c.tenant_id == user.tenant_id).order_by(sp.c.name)).scalars()]
    builtin = [{"id": f"builtin:{k}", "source": "BUILTIN", "rule_overrides": {}, **v}
               for k, v in cat.BUILTIN_PRESETS.items()]
    return [_preset_summary(p) for p in builtin + own]


@router.get("/presets/{preset_id}")
def get_preset(preset_id: str, user: Principal = Depends(require("soa", "view"))):
    with engine.connect() as conn:
        return _preset(conn, user.tenant_id, preset_id)


class PresetIn(StrictModel):
    name: str
    description: str | None = None
    #: also carry this organisation's rule changes (built-ins switched off, custom rules)
    include_rules: bool = False


def _unique_name(conn, tenant_id: str, name: str) -> str:
    sp = t("scope_presets")
    taken = set(conn.execute(select(sp.c.name).where(sp.c.tenant_id == tenant_id)).scalars())
    taken |= {b["name"] for b in cat.BUILTIN_PRESETS.values()}
    if name not in taken:
        return name
    n = 2
    while f"{name} ({n})" in taken:
        n += 1
    return f"{name} ({n})"


def _insert_preset(conn, tenant_id: str, user_id: str, data: dict) -> str:
    sp = t("scope_presets")
    pid = str(uuid.uuid4())
    now = now_iso()
    conn.execute(insert(sp).values(id=pid, tenant_id=tenant_id, created_by_user_id=user_id,
                                   created_at=now, updated_at=now, **data))
    return pid


@router.post("/presets", status_code=201)
def save_preset(body: PresetIn, user: Principal = Depends(require("soa", "edit"))):
    """Save the current profile as a reusable sector preset."""
    name = (body.name or "").strip()[:200]
    if not name:
        raise HTTPException(400, "a preset needs a name")
    r = t("scope_applicability_rules")
    with _guard("save the preset"), engine.begin() as conn:
        prof = _profile(conn, user.tenant_id)
        if _latest_revision(conn, user.tenant_id, prof["id"]) is None:
            raise HTTPException(409, "save the scope profile first: a preset is a copy of it")
        sp = t("scope_presets")
        if conn.execute(select(sp.c.id).where(sp.c.tenant_id == user.tenant_id, sp.c.name == name)).first() \
                or name in {b["name"] for b in cat.BUILTIN_PRESETS.values()}:
            raise HTTPException(409, f"a preset named {name!r} already exists")
        overrides: dict = {}
        if body.include_rules:
            rows = [dict(x) for x in conn.execute(select(r).where(r.c.tenant_id == user.tenant_id)).mappings()]
            overrides = _validate_overrides({
                "disabled_builtins": [x["builtin_key"] for x in rows if x["source"] == "BUILTIN" and not x["enabled"]],
                "custom_rules": [x for x in rows if x["source"] == "CUSTOM" and x["enabled"]]})
        pid = _insert_preset(conn, user.tenant_id, user.user_id, {
            "name": name, "description": _text(body.description, 1000), "answers": prof["answers"] or {},
            "premises": [_premise_snapshot(p) for p in _premises(conn, user.tenant_id, prof["id"])],
            "scope_statement": prof["scope_statement"], "exclusions_note": prof["exclusions_note"],
            "rule_overrides": overrides})
        out = _preset(conn, user.tenant_id, pid)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.preset_saved",
                 entity_type="scope_preset", entity_id=pid, detail={"name": name})
    return out


@router.delete("/presets/{preset_id}")
def delete_preset(preset_id: str, user: Principal = Depends(require("soa", "edit"))):
    if preset_id.startswith("builtin:"):
        raise HTTPException(400, "built-in presets cannot be deleted")
    sp = t("scope_presets")
    with _guard("delete the preset"), engine.begin() as conn:
        p = _preset(conn, user.tenant_id, preset_id)
        conn.execute(delete(sp).where(sp.c.id == preset_id, sp.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.preset_deleted",
                 entity_type="scope_preset", entity_id=preset_id, detail={"name": p["name"]})
    return {"ok": True}


@router.get("/presets/{preset_id}/export.json")
def export_preset(preset_id: str, user: Principal = Depends(require("soa", "view"))):
    """A file another organisation can import. Carries no ids and nothing tenant-specific."""
    with engine.connect() as conn:
        p = _preset(conn, user.tenant_id, preset_id)
    doc = {"format": PRESET_FORMAT, "version": 1, "name": p["name"], "description": p.get("description"),
           "answers": p.get("answers") or {}, "premises": p.get("premises") or [],
           "scope_statement": p.get("scope_statement"), "exclusions_note": p.get("exclusions_note"),
           "rule_overrides": p.get("rule_overrides") or {}}
    safe = "".join(ch if ch.isalnum() or ch in " -_" else "_" for ch in p["name"]).strip() or "preset"
    return Response(json.dumps(doc, indent=2, ensure_ascii=False), media_type="application/json",
                    headers={"Content-Disposition": attachment(f"{safe}.scope-preset.json")})


@router.post("/presets/import", status_code=201)
def import_preset(body: dict, user: Principal = Depends(require("soa", "edit"))):
    """The JSON an export produced. Everything is re-validated: it may come from anywhere."""
    if body.get("format") != PRESET_FORMAT or body.get("version") != 1:
        raise HTTPException(400, "not an AuditRail scope preset file (format / version)")
    unknown = set(body) - {"format", "version", "name", "description", "answers", "premises",
                           "scope_statement", "exclusions_note", "rule_overrides"}
    if unknown:
        raise HTTPException(400, f"unknown field {sorted(unknown)[0]!r} in the preset file")
    name = str(body.get("name") or "").strip()[:200]
    if not name:
        raise HTTPException(400, "the preset file has no name")
    data = {"description": _text(body.get("description"), 1000),
            "answers": cat.validate_answers(body.get("answers") or {}),
            "premises": [_premise_snapshot(p) for p in cat.validate_premises(body.get("premises") or [])],
            "scope_statement": _text(body.get("scope_statement")),
            "exclusions_note": _text(body.get("exclusions_note")),
            "rule_overrides": _validate_overrides(body.get("rule_overrides"))}
    with _guard("import the preset"), engine.begin() as conn:
        name = _unique_name(conn, user.tenant_id, name)
        pid = _insert_preset(conn, user.tenant_id, user.user_id, {"name": name, **data})
        out = _preset(conn, user.tenant_id, pid)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.preset_imported",
                 entity_type="scope_preset", entity_id=pid, detail={"name": name})
    return out


class ApplyPresetIn(StrictModel):
    #: also apply the preset's rule changes (built-ins switched off, custom rules added)
    include_rules: bool = True


@router.post("/presets/{preset_id}/apply")
def apply_preset(preset_id: str, body: ApplyPresetIn | None = None,
                 user: Principal = Depends(require("soa", "edit"))):
    """Start the profile from a preset: answers, premises and statements are replaced (one new
    revision) and remain editable. Rules: listed built-ins are switched off and custom rules not
    already present are added; nothing is deleted."""
    include_rules = body.include_rules if body else True
    r = t("scope_applicability_rules")
    with _guard("apply the preset"), engine.begin() as conn:
        p = _preset(conn, user.tenant_id, preset_id)
        answers = cat.validate_answers(p.get("answers") or {})
        premises = cat.validate_premises(p.get("premises") or [])
        prof = _profile(conn, user.tenant_id, lock=True)
        prof, rev = _save_content(conn, user.tenant_id, prof, user.user_id, answers=answers,
                                  premises=premises, scope_statement=p.get("scope_statement"),
                                  exclusions_note=p.get("exclusions_note"), preset_key=preset_id,
                                  note=f"Started from preset: {p['name']}")
        changed_rules = 0
        ov = p.get("rule_overrides") or {}
        if include_rules and ov:
            rules_domain.ensure_builtins(conn, user.tenant_id)
            if ov.get("disabled_builtins"):
                changed_rules += conn.execute(update(r).where(
                    r.c.tenant_id == user.tenant_id, r.c.source == "BUILTIN", r.c.enabled.is_(True),
                    r.c.builtin_key.in_(ov["disabled_builtins"])).values(enabled=False)).rowcount
            existing = {(x["target_kind"], x["framework_code"], x["target_ref"], json.dumps(x["condition"], sort_keys=True))
                        for x in conn.execute(select(r).where(r.c.tenant_id == user.tenant_id,
                                                              r.c.source == "CUSTOM")).mappings()}
            now = now_iso()
            for cr in ov.get("custom_rules") or []:
                key = (cr["target_kind"], cr["framework_code"], cr["target_ref"], json.dumps(cr["condition"], sort_keys=True))
                if key in existing:
                    continue
                conn.execute(insert(r).values(id=str(uuid.uuid4()), tenant_id=user.tenant_id,
                                              source="CUSTOM", enabled=True, created_by_user_id=user.user_id,
                                              created_at=now, updated_at=now, **cr))
                existing.add(key)
                changed_rules += 1
        out = _profile_out(conn, user.tenant_id, prof)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="scope.preset_applied",
                 entity_type="scope_profile", entity_id=prof["id"],
                 detail={"preset": p["name"], "revision_no": rev["revision_no"] if rev else None,
                         "rules_changed": changed_rules})
    return {**out, "rules_changed": changed_rules}
