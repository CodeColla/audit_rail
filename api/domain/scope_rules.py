"""#86 — applicability rules: scope facts → "this clause / control applies, or does not, and why".

A rule names one target (a framework clause by framework code + ref, or a control by code) and a
condition over the facts from `scope_catalog.derive`:

    {"any": [...], "all": [...], "none": [...]}

It holds when at least one `any` fact holds (an empty `any` is ignored), every `all` fact holds and
no `none` fact holds. A target with several rules is applicable only if all of them hold; the first
that fails gives the not-applicable justification. If a rule needs a fact whose question has not
been answered, the target gets **no proposal** at all: an unanswered question never excludes a
control by omission.

Built-in rules are written from general ISO/IEC 27001:2022, SOC 2 and RBI knowledge and are
**advisory**: an auditor should review them, and each tenant can disable a built-in or add its own.
They are seeded into `scope_applicability_rules` lazily (on the first rules read or edit), the way
`privacy_deadline_policies` is, so signup is not touched. Until then, and for any built-in added in
a later release, `effective_rules` uses the code copy, so a read never has to write.

Two applicability notions stay separate, as they are in the product: per **clause** in a
framework's SoA (`applicability_statements.applicable`) and per **control** in the library
(`controls.applicability`, shown as "dormant"). A proposal covers both, item by item.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException
from sqlalchemy import and_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core.database import t
from api.core.util import now_iso
from api.domain import scope_catalog as cat

ISO = "ISO27001-2022"
SOC2 = "SOC2"
RBI = "RBI-ITO"

_DEV = {"any": ["in_house_dev", "outsourced_dev"]}
_SITES = {"any": ["premises_in_scope", "own_datacenter"]}
_NO_DEV = "Out of scope: the organisation does not develop software, in house or outsourced."
_NO_SITES = "Out of scope: no premises are inside the ISMS scope."


def _r(key, kind, ref, condition, why, framework=None):
    return {"key": key, "target_kind": kind, "framework_code": framework, "target_ref": ref,
            "condition": condition, "na_justification": why}


BUILTIN_RULES: tuple[dict, ...] = (
    # ── ISO/IEC 27001:2022 Annex A (refs as seeded by api/domain/frameworks.py)
    *[_r(f"iso.{ref}.dev", "CLAUSE", ref, _DEV, _NO_DEV, ISO)
      for ref in ("A.8.25", "A.8.26", "A.8.28", "A.8.29", "A.8.31")],
    _r("iso.A.5.23.cloud", "CLAUSE", "A.5.23", {"all": ["uses_cloud"]},
       "Out of scope: the organisation uses no cloud services.", ISO),
    _r("iso.A.5.34.pii", "CLAUSE", "A.5.34", {"all": ["processes_personal_data"]},
       "Out of scope: the organisation does not process personal data (PII).", ISO),
    _r("iso.A.6.7.remote", "CLAUSE", "A.6.7", {"all": ["remote_workforce"]},
       "Out of scope: all staff work on site; there is no remote working.", ISO),
    *[_r(f"iso.{ref}.sites", "CLAUSE", ref, _SITES, _NO_SITES, ISO)
      for ref in ("A.7.1", "A.7.2", "A.7.4")],
    _r("iso.A.7.11.dc", "CLAUSE", "A.7.11", {"any": ["own_datacenter", "it_premises_in_scope"]},
       "Out of scope: no data centre, server room or IT facility of the organisation is inside "
       "the ISMS scope; supporting utilities are the hosting provider's.", ISO),
    # ── SOC 2: Availability is an optional category; physical access needs a site in scope
    *[_r(f"soc2.{ref}.availability", "CLAUSE", ref, {"any": ["own_platform", "dr_bcp_required"]},
         "Out of scope: the Availability criteria are not in scope, as no platform is operated "
         "for customers and no availability commitment is made.", SOC2)
      for ref in ("A1.1", "A1.2", "A1.3")],
    _r("soc2.CC6.4.sites", "CLAUSE", "CC6.4", _SITES, _NO_SITES, SOC2),
    # ── RBI outsourcing of IT services: for regulated entities and their IT service providers
    *[_r(f"rbi.{ref}.regulated", "CLAUSE", ref, {"any": ["reg_rbi", "serves_banking"]},
         "Out of scope: the organisation is not RBI-regulated and does not serve RBI-regulated "
         "entities.", RBI)
      for ref in ("2.1", "2.2", "3.1", "3.2", "4.1", "4.2", "5.1", "5.2", "6.1", "6.2", "7.1", "8.1")],
    # ── the control library (codes from api/domain/control_library.py)
    *[_r(f"ctl.CS.{n}.cloud", "CONTROL", f"CS {n}.a", {"all": ["uses_cloud"]},
         "Out of scope: the organisation uses no cloud services.") for n in range(1, 7)],
    *[_r(f"ctl.AS.{n}.dev", "CONTROL", f"AS {n}.a", _DEV, _NO_DEV) for n in range(1, 8)],
    *[_r(f"ctl.DP.{n}.pii", "CONTROL", f"DP {n}.a", {"all": ["processes_personal_data"]},
         "Out of scope: the organisation does not process personal data (PII).") for n in (6, 7)],
    *[_r(f"ctl.PE.{n}.sites", "CONTROL", f"PE {n}.a", _SITES, _NO_SITES) for n in (1, 2, 3)],
    _r("ctl.PE.4.dc", "CONTROL", "PE 4.a", {"any": ["own_datacenter", "uses_cloud"]},
       "Out of scope: the organisation runs no servers in a data centre or cloud of its own."),
    *[_r(f"ctl.AI.{n}.ai", "CONTROL", f"AI {n}.a", {"all": ["uses_ai"]},
         "Out of scope: the organisation neither builds nor uses AI / ML models.") for n in range(1, 5)],
    _r("ctl.HR.5.dev", "CONTROL", "HR 5.a", {"any": ["in_house_dev"]},
       "Out of scope: no staff write code, so no secure-coding training is needed."),
)
BUILTIN_BY_KEY = {r["key"]: r for r in BUILTIN_RULES}


# ─────────────────────────────────────────────────────────────── conditions

def validate_condition(raw) -> dict:
    if not isinstance(raw, dict):
        raise HTTPException(400, "condition must be an object with any / all / none lists")
    unknown = set(raw) - {"any", "all", "none"}
    if unknown:
        raise HTTPException(400, f"condition: unknown key {sorted(unknown)[0]!r} (use any, all, none)")
    out: dict = {}
    for k in ("any", "all", "none"):
        v = raw.get(k) or []
        if not isinstance(v, list) or not all(isinstance(f, str) for f in v):
            raise HTTPException(400, f"condition.{k} must be a list of fact names")
        bad = [f for f in v if f not in cat.FACTS]
        if bad:
            raise HTTPException(400, f"unknown fact {bad[0]!r}; see GET /scope/catalog")
        if v:
            out[k] = list(dict.fromkeys(v))
    if not out:
        raise HTTPException(400, "a condition needs at least one fact")
    return out


def facts_in(condition: dict) -> set[str]:
    return {f for k in ("any", "all", "none") for f in condition.get(k, [])}


def evaluate(condition: dict, facts: set[str], known: set[str]) -> tuple[bool | None, list[str]]:
    """(holds?, the facts that made it hold). None = it turns on an unanswered question.

    Three-valued, so an answer that already settles the condition is enough: `any` holds as
    soon as one known fact holds, `all` fails as soon as one known fact fails."""
    def val(f: str) -> bool | None:
        return (f in facts) if f in known else None

    parts: list[bool | None] = []
    any_ = condition.get("any", [])
    if any_:
        vs = [val(f) for f in any_]
        parts.append(True if True in vs else (False if all(v is False for v in vs) else None))
    for f in condition.get("all", []):
        parts.append(val(f))
    for f in condition.get("none", []):
        v = val(f)
        parts.append(None if v is None else not v)
    if False in parts:
        return False, []
    if None in parts:
        return None, []
    return True, [f for f in any_ if f in facts] + list(condition.get("all", []))


def describe(condition: dict) -> str:
    """The condition in words, for the Rules tab."""
    parts = []
    if condition.get("any"):
        parts.append("the organisation " + " or ".join(cat.fact_label(f) for f in condition["any"]))
    if condition.get("all"):
        parts.append("it " + " and ".join(cat.fact_label(f) for f in condition["all"]))
    if condition.get("none"):
        parts.append("it does not " + " or ".join(cat.fact_label(f) for f in condition["none"]))
    return "Applies when " + "; ".join(parts) + "."


def in_scope_text(met: list[str]) -> str:
    if not met:
        return "In scope per the ISMS scope profile."
    return "In scope: the organisation " + " and ".join(cat.fact_label(f) for f in met) + "."


# ─────────────────────────────────────────────────────────────── storage

def ensure_builtins(conn, tenant_id: str) -> int:
    """Insert any built-in the tenant does not have yet. Never changes an existing row (a tenant
    may have disabled one or reworded its justification)."""
    r = t("scope_applicability_rules")
    have = set(conn.execute(select(r.c.builtin_key).where(
        r.c.tenant_id == tenant_id, r.c.source == "BUILTIN")).scalars())
    missing = [b for b in BUILTIN_RULES if b["key"] not in have]
    if not missing:
        return 0
    now = now_iso()
    conn.execute(pg_insert(r).values([
        {"id": str(uuid.uuid4()), "tenant_id": tenant_id, "target_kind": b["target_kind"],
         "framework_code": b["framework_code"], "target_ref": b["target_ref"],
         "condition": b["condition"], "na_justification": b["na_justification"], "enabled": True,
         "source": "BUILTIN", "builtin_key": b["key"], "created_at": now, "updated_at": now}
        for b in missing]).on_conflict_do_nothing())
    return len(missing)


def effective_rules(conn, tenant_id: str) -> list[dict]:
    """Every enabled rule: the tenant's rows, plus the code copy of any built-in not seeded yet."""
    r = t("scope_applicability_rules")
    rows = [dict(x) for x in conn.execute(select(r).where(r.c.tenant_id == tenant_id)).mappings()]
    seeded = {x["builtin_key"] for x in rows if x["source"] == "BUILTIN"}
    rows += [{"id": None, "target_kind": b["target_kind"], "framework_code": b["framework_code"],
              "target_ref": b["target_ref"], "condition": b["condition"],
              "na_justification": b["na_justification"], "enabled": True, "source": "BUILTIN",
              "builtin_key": b["key"]}
             for b in BUILTIN_RULES if b["key"] not in seeded]
    order = {b["key"]: i for i, b in enumerate(BUILTIN_RULES)}
    rows.sort(key=lambda x: (x["source"] != "BUILTIN", order.get(x["builtin_key"], 0),
                             x.get("created_at") or ""))
    return [x for x in rows if x["enabled"]]


def profile_state(conn, tenant_id: str) -> dict | None:
    """The profile, its premises, facts / known facts and latest revision, or None when no
    revision exists yet (nothing has been saved, so there is nothing to propose from)."""
    sp, pr, rv = t("scope_profiles"), t("scope_premises"), t("scope_profile_revisions")
    prof = conn.execute(select(sp).where(sp.c.tenant_id == tenant_id)).mappings().first()
    if prof is None:
        return None
    rev = conn.execute(select(rv.c.seq, rv.c.revision_no, rv.c.created_at).where(
        rv.c.profile_id == prof["id"], rv.c.tenant_id == tenant_id)
        .order_by(rv.c.revision_no.desc()).limit(1)).mappings().first()
    if rev is None:
        return None
    premises = [dict(p) for p in conn.execute(select(pr).where(
        pr.c.profile_id == prof["id"], pr.c.tenant_id == tenant_id)
        .order_by(pr.c.sort_order, pr.c.name)).mappings()]
    facts, known = cat.derive(prof["answers"] or {}, premises)
    return {"profile": dict(prof), "premises": premises, "facts": facts, "known": known,
            "revision": dict(rev)}


# ─────────────────────────────────────────────────────────────── evaluation

def _decide(rules: list[dict], facts: set[str], known: set[str]) -> dict:
    """One target's verdict from all its rules."""
    met_all: list[str] = []
    unknown: set[str] = set()
    for rule in rules:
        ok, met = evaluate(rule["condition"], facts, known)
        if ok is None:
            unknown |= facts_in(rule["condition"]) - known
            continue
        if not ok:
            return {"applicable": False, "justification": rule["na_justification"],
                    "rule_id": rule["id"], "rule_key": rule["builtin_key"]}
        met_all += [m for m in met if m not in met_all]
    if unknown:
        return {"applicable": None, "needs": cat.unanswered_for(unknown, known)}
    return {"applicable": True, "justification": in_scope_text(met_all),
            "rule_id": rules[0]["id"], "rule_key": rules[0]["builtin_key"]}


def _by_target(rules: list[dict]) -> dict[tuple, list[dict]]:
    out: dict[tuple, list[dict]] = {}
    for r in rules:
        key = (r["target_kind"], r["framework_code"] or "", r["target_ref"].strip())
        out.setdefault(key, []).append(r)
    return out


def control_verdicts(conn, tenant_id: str, state: dict | None = None) -> dict[str, dict]:
    """control id -> verdict, for every active control a rule speaks about."""
    state = state if state is not None else profile_state(conn, tenant_id)
    if state is None:
        return {}
    rules = _by_target(effective_rules(conn, tenant_id))
    c = t("controls")
    out = {}
    for row in conn.execute(select(c.c.id, c.c.code).where(
            c.c.tenant_id == tenant_id, c.c.status == "active")).mappings():
        rs = rules.get(("CONTROL", "", row["code"]))
        if rs:
            out[row["id"]] = _decide(rs, state["facts"], state["known"])
    return out


def human_set_controls(conn, tenant_id: str) -> set[str]:
    """Controls whose applicability a person decided: edited by hand (control.updated carrying
    `applicability`), or accepted from an applied proposal. The library seed is not a decision."""
    al = t("activity_log")
    ids = set(conn.execute(select(al.c.entity_id).where(
        al.c.tenant_id == tenant_id, al.c.action == "control.updated",
        al.c.entity_type == "control", al.c.detail.like('%"applicability"%'))).scalars())
    spi, sop = t("soa_proposal_items"), t("soa_proposals")
    ids |= set(conn.execute(select(spi.c.control_id).join(sop, and_(
        sop.c.id == spi.c.proposal_id, sop.c.tenant_id == spi.c.tenant_id)).where(
        spi.c.tenant_id == tenant_id, spi.c.target_kind == "CONTROL",
        spi.c.decision == "ACCEPTED", sop.c.status == "APPLIED")).scalars())
    return ids


def human_decided(conn, tenant_id: str, soa_id: str) -> tuple[set[str], set[str]]:
    """(clause ids, control ids) a person has decided as of now. A proposal NEVER changes these
    (Decision 5 as approved): the snapshot taken when the proposal was made is not enough, since a
    person may decide afterwards, even keeping the same value."""
    aps = t("applicability_statements")
    clauses = set(conn.execute(select(aps.c.clause_id).where(
        aps.c.tenant_id == tenant_id, aps.c.soa_id == soa_id,
        aps.c.updated_by_user_id.isnot(None))).scalars())
    return clauses, human_set_controls(conn, tenant_id)


def decided_by_person(item: dict, clauses: set[str], controls: set[str]) -> bool:
    """At proposal time or since."""
    if item["current_set_by_human"]:
        return True
    if item["target_kind"] == "CLAUSE":
        return item["clause_id"] in clauses
    return item["control_id"] in controls


def build_items(conn, tenant_id: str, framework: dict, soa_id: str, state: dict) -> dict:
    """What the rules propose now for this framework's clauses and the control library, with the
    current state of each target. Reads only."""
    rules = _by_target(effective_rules(conn, tenant_id))
    facts, known = state["facts"], state["known"]
    fc, aps, c = t("framework_clauses"), t("applicability_statements"), t("controls")
    stored = {r["clause_id"]: dict(r) for r in conn.execute(select(aps).where(
        aps.c.soa_id == soa_id, aps.c.tenant_id == tenant_id)).mappings()}
    items, needs = [], []
    for cl in conn.execute(select(fc.c.id, fc.c.ref, fc.c.title).where(
            fc.c.framework_id == framework["id"], fc.c.tenant_id == tenant_id)
            .order_by(fc.c.sort_order, fc.c.ref)).mappings():
        rs = rules.get(("CLAUSE", framework["code"], cl["ref"]))
        if not rs:
            continue
        v = _decide(rs, facts, known)
        if v["applicable"] is None:
            needs.append({"target_kind": "CLAUSE", "ref": cl["ref"], "title": cl["title"],
                          "questions": v["needs"]})
            continue
        st = stored.get(cl["id"])
        items.append({"target_kind": "CLAUSE", "clause_id": cl["id"], "control_id": None,
                      "ref": cl["ref"], "title": cl["title"], "rule_id": v["rule_id"],
                      "proposed_applicable": v["applicable"],
                      "proposed_justification": v["justification"],
                      "current_applicable": st["applicable"] if st else True,
                      "current_justification": st["justification"] if st else None,
                      "current_set_by_human": bool(st and st["updated_by_user_id"])})
    human = human_set_controls(conn, tenant_id)
    for ctl in conn.execute(select(c.c.id, c.c.code, c.c.statement, c.c.applicability,
                                   c.c.na_justification).where(
            c.c.tenant_id == tenant_id, c.c.status == "active")).mappings():
        rs = rules.get(("CONTROL", "", ctl["code"]))
        if not rs:
            continue
        v = _decide(rs, facts, known)
        if v["applicable"] is None:
            needs.append({"target_kind": "CONTROL", "ref": ctl["code"], "title": ctl["statement"],
                          "questions": v["needs"]})
            continue
        items.append({"target_kind": "CONTROL", "clause_id": None, "control_id": ctl["id"],
                      "ref": ctl["code"], "title": ctl["statement"], "rule_id": v["rule_id"],
                      "proposed_applicable": v["applicable"],
                      "proposed_justification": v["justification"],
                      "current_applicable": ctl["applicability"] == "applicable",
                      "current_justification": ctl["na_justification"],
                      "current_set_by_human": ctl["id"] in human})
    return {"items": items, "needs_answers": needs}


def group(item: dict) -> str:
    """unchanged | conflict | applicable | not_applicable. A conflict is a change to something a
    person decided: shown, never accepted, never applied."""
    if item["proposed_applicable"] == item["current_applicable"]:
        return "unchanged"
    if item["current_set_by_human"]:
        return "conflict"
    return "applicable" if item["proposed_applicable"] else "not_applicable"


def summarise(items: list[dict], needs: list[dict]) -> dict:
    counts = {g: 0 for g in ("applicable", "not_applicable", "unchanged", "conflict")}
    for it in items:
        counts[group(it)] += 1
    return {**counts, "total": len(items), "needs_answers": len(needs),
            "clauses": sum(1 for i in items if i["target_kind"] == "CLAUSE"),
            "controls": sum(1 for i in items if i["target_kind"] == "CONTROL")}


# ─────────────────────────────────────────────────────────────── the SoA's view of scope

_PREMISE_FIELDS = ("name", "city", "country", "kind", "headcount", "in_isms_scope",
                   "it_operations", "exclusion_reason")


def soa_scope(conn, tenant_id: str, soa_id: str | None = None) -> dict | None:
    """What the SoA page banner and the exported SoA say about scope; None before the first
    save. Reads only."""
    state = profile_state(conn, tenant_id)
    if state is None:
        return None
    prof = state["profile"]
    open_id = None
    if soa_id:
        sop = t("soa_proposals")
        open_id = conn.execute(select(sop.c.id).where(
            sop.c.soa_id == soa_id, sop.c.tenant_id == tenant_id, sop.c.status == "OPEN")).scalar()
    snap = [{k: p[k] for k in _PREMISE_FIELDS} for p in state["premises"]]
    return {"status": prof["status"], "confirmed_at": prof["confirmed_at"],
            "scope_statement": prof["scope_statement"], "exclusions_note": prof["exclusions_note"],
            "revision_no": state["revision"]["revision_no"],
            "revised_at": state["revision"]["created_at"],
            "premises_in_scope": [p for p in snap if p["in_isms_scope"]],
            "premises_excluded": [p for p in snap if not p["in_isms_scope"]],
            "open_proposal_id": open_id}
