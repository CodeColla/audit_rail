"""Per-framework readiness: one computation for the screen, the report and the SoA (#29).

`GET /api/frameworks/{id}/readiness` used to compute this inline. It moved here unchanged so the
downloadable report and the SoA's suggested implementation status read the very same numbers:
a report that could disagree with the screen would be worse than no report.

Three states, deliberately distinct — collapsing them is how a compliance dashboard tells a
comfortable lie:

  * `uncovered`  — no applicable control is mapped. Real gap.
  * `stale`      — a control is mapped, but it has no evidence at all, or the newest has expired.
                   Answered on paper, unprovable in an audit.
  * `covered`    — mapped, applicable, and backed by evidence that has not expired.

`stale` carries a `stale_reason` (#37):

  * `evidence`      — the rule above: no evidence, or only expired evidence.
  * `failing_test`  — EVERY mapped applicable control has at least one enabled automated test
                      and EVERY one of those tests is failing with no active exception. Fresh
                      evidence does not save it: the test shows the control is broken now. A
                      clause with any control lacking a test keeps the evidence rule, so
                      controls nobody automated behave exactly as before.

Evidence freshness reuses `util.evidence_status` (`valid | expiring | expired | no_expiry`), the
same helper the control list and the evidence-gap view use. `expiring` still counts as covered —
it is a warning, not a gap — and `no_expiry` counts too, because plenty of real evidence (a signed
NDA, a certificate of incorporation) legitimately never expires.
"""

from __future__ import annotations

from sqlalchemy import func, select

from api.control_tests.engine import tests_by_control
from api.core.database import t
from api.core.util import evidence_status, natural_key, today_iso

#: Best-first, for picking the freshest proof behind a clause.
_FRESHNESS_RANK = {"valid": 4, "no_expiry": 4, "expiring": 3, "expired": 2, "none": 1}


def template_usage(conn, tenant_id: str) -> dict[str, dict]:
    """`template id -> {status, document_id, document_title}` for every live template.

    `in_use` when a document started from it has a published version, `draft` when one exists
    but is not published yet, `missing` when nothing has been started from it."""
    d = t("documents")
    out: dict[str, dict] = {}
    for tpl in conn.execute(select(d.c.id).where(
            d.c.tenant_id == tenant_id, d.c.document_type == "TEMPLATE",
            d.c.status == "ACTIVE")).scalars():
        out[tpl] = {"status": "missing", "document_id": None, "document_title": None}
    if not out:
        return out
    for r in conn.execute(
            select(d.c.id, d.c.title, d.c.created_from_document_id,
                   d.c.current_published_version_id)
            .where(d.c.tenant_id == tenant_id, d.c.status == "ACTIVE",
                   d.c.document_type != "TEMPLATE",
                   d.c.created_from_document_id.in_(list(out)))
            .order_by(d.c.title)).mappings():
        cur = out[r["created_from_document_id"]]
        status = "in_use" if r["current_published_version_id"] else "draft"
        if cur["status"] == "missing" or (cur["status"] == "draft" and status == "in_use"):
            cur.update(status=status, document_id=r["id"], document_title=r["title"])
    return out


def suggested_templates(conn, tenant_id: str, clause_ids: list[str]) -> dict[str, list[dict]]:
    """`clause id -> [{id, title, status, document_id, document_title}]` from the clause tags."""
    if not clause_ids:
        return {}
    d, ptc = t("documents"), t("policy_template_clauses")
    usage = template_usage(conn, tenant_id)
    out: dict[str, list[dict]] = {}
    for r in conn.execute(
            select(ptc.c.clause_id, d.c.id, d.c.title)
            .select_from(ptc.join(d, d.c.id == ptc.c.document_id))
            .where(ptc.c.tenant_id == tenant_id, ptc.c.clause_id.in_(clause_ids),
                   d.c.status == "ACTIVE", d.c.document_type == "TEMPLATE")
            .order_by(d.c.title)).mappings():
        u = usage.get(r["id"], {"status": "missing", "document_id": None, "document_title": None})
        out.setdefault(r["clause_id"], []).append({"id": r["id"], "title": r["title"], **u})
    return out


def compute(conn, tenant_id: str, framework_id: str) -> dict:
    """`{clauses, summary, total}` for a framework the caller already proved is theirs."""
    fc, ccm, c, ec, ev = (t("framework_clauses"), t("control_clause_map"), t("controls"),
                          t("evidence_controls"), t("evidence"))
    today = today_iso()

    # Newest evidence per control, so a clause reflects its freshest proof. A control ABSENT
    # from this map has no evidence at all — which is a different thing from evidence with no
    # expiry date, and the two must not collapse into one state.
    latest: dict[str, str | None] = {}
    for r in conn.execute(
            select(ec.c.control_id, func.max(ev.c.valid_until).label("valid_until"))
            .select_from(ec.join(ev, ev.c.id == ec.c.evidence_id))
            .where(ec.c.tenant_id == tenant_id)
            .group_by(ec.c.control_id)).mappings():
        latest[r["control_id"]] = r["valid_until"]

    def freshness(control_id: str) -> str:
        if control_id not in latest:
            return "none"                      # nothing attached at all
        return evidence_status(latest[control_id], today)

    by_clause: dict[str, list[dict]] = {}
    for r in conn.execute(
            select(ccm.c.clause_id, c.c.id, c.c.code, c.c.statement, c.c.applicability)
            .select_from(ccm.join(c, c.c.id == ccm.c.control_id))
            .where(ccm.c.tenant_id == tenant_id, c.c.status == "active")).mappings():
        by_clause.setdefault(r["clause_id"], []).append(dict(r))

    clauses = sorted(conn.execute(select(fc).where(fc.c.framework_id == framework_id,
                                                   fc.c.tenant_id == tenant_id)).mappings(),
                     key=lambda x: (x["sort_order"], natural_key(x["ref"])))
    templates = suggested_templates(conn, tenant_id, [cl["id"] for cl in clauses])
    tested = tests_by_control(conn, tenant_id)

    out, tally = [], {"covered": 0, "stale": 0, "uncovered": 0}
    for cl in clauses:
        controls = [x for x in by_clause.get(cl["id"], []) if x["applicability"] == "applicable"]
        fresh = [freshness(x["id"]) for x in controls]
        failing_tests: list[str] = []
        if not controls:
            state, reason = "uncovered", None
        elif all(x["id"] in tested and tested[x["id"]]["failing"] for x in controls):
            state, reason = "stale", "failing_test"
            failing_tests = sorted({n for x in controls for n in tested[x["id"]]["failing_tests"]})
        elif any(f not in ("none", "expired") for f in fresh):
            state, reason = "covered", None
        else:
            state, reason = "stale", "evidence"
        tally[state] += 1
        dated = [latest[x["id"]] for x in controls if latest.get(x["id"])]
        out.append({
            "id": cl["id"], "ref": cl["ref"], "title": cl["title"], "state": state,
            "stale_reason": reason, "failing_tests": failing_tests,
            "controls": [{"id": x["id"], "code": x["code"], "statement": x["statement"]}
                         for x in controls],
            "evidence": {
                "freshness": max(fresh, key=_FRESHNESS_RANK.get) if fresh else "none",
                "latest_valid_until": max(dated) if dated else None,
            },
            "suggested_templates": templates.get(cl["id"], []),
        })
    return {"clauses": out, "summary": tally, "total": len(out)}
