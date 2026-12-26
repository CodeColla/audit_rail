"""Dashboard — audit-readiness summary and the four 'needs attention' queues (M5)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text

from api.core.auth import Principal, get_current_user
from api.core.permissions import load_permissions, require
from api.core.database import get_conn, t
from api.core.util import add_days, evidence_status, review_status, today_iso

#: #31: training rows reach the dashboard this many days before they are due.
TRAINING_QUEUE_DAYS = 14

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("")
def dashboard(user: Principal = Depends(require("dashboard", "view")), conn=Depends(get_conn)):
    tid = user.tenant_id
    today = today_iso()
    a, q, r = t("assessments"), t("questions"), t("responses")

    # readiness per assessment
    assessments = conn.execute(select(a).where(a.c.tenant_id == tid)).mappings().all()
    total_q = total_a = stock_a = 0
    readiness = []
    for asm in assessments:
        tq = conn.execute(select(func.count()).where(
            q.c.template_id == asm["template_id"])).scalar()
        an = conn.execute(select(func.count()).where(
            r.c.assessment_id == asm["id"], r.c.response_value.isnot(None))).scalar()
        st = conn.execute(select(func.count()).where(
            r.c.assessment_id == asm["id"],
            r.c.prefilled_from_control_id.isnot(None))).scalar()
        total_q += tq; total_a += an; stock_a += st
        readiness.append({
            "assessment_id": asm["id"], "bank_name": asm["bank_name"],
            "status": asm["status"], "answered": an, "total": tq,
            "pct": round(100 * an / tq) if tq else 0})

    open_asks_n = conn.execute(
        select(func.count()).select_from(r).join(a, r.c.assessment_id == a.c.id)
        .where(a.c.tenant_id == tid, r.c.workflow_status == "ask_pending")).scalar()

    # evidence freshness
    ev = t("evidence")
    # Only FULFILLED evidence can be "fresh" — counting draft/requested placeholders in the
    # denominator quietly deflated the number.
    ev_rows = conn.execute(select(ev.c.valid_until).where(
        ev.c.tenant_id == tid, ev.c.state == "FULFILLED")).scalars().all()
    fresh = sum(1 for v in ev_rows if evidence_status(v, today) in ("valid", "no_expiry"))
    ev_total = len(ev_rows)

    kpis = {
        "overall_readiness_pct": round(100 * total_a / total_q) if total_q else 0,
        "answered_from_stock_pct": round(100 * stock_a / total_a) if total_a else 0,
        "open_auditor_asks": open_asks_n,
        "evidence_freshness_pct": round(100 * fresh / ev_total) if ev_total else 100,
    }

    # ── queues ──────────────────────────────────────────────────────────────
    tasks, runs = t("tasks"), t("task_runs")
    overdue_tasks = [dict(x) for x in conn.execute(
        select(runs.c.id.label("run_id"), runs.c.due_at, runs.c.status,
               tasks.c.id.label("task_id"), tasks.c.title)
        .join(tasks, runs.c.task_id == tasks.c.id)
        # P4-S9: excludes paused tasks. Pausing (e.g. automatically, when its control is
        # retired) is supposed to stop a task from nagging anyone — before this it stayed
        # cosmetic, since a paused task's stale run kept surfacing here regardless.
        .where(tasks.c.tenant_id == tid, runs.c.status.in_(("pending", "overdue")),
               runs.c.due_at < today, tasks.c.status == "active")
        .order_by(runs.c.due_at)).mappings()]

    expiring_evidence = []
    for e in conn.execute(select(ev).where(ev.c.tenant_id == tid)).mappings():
        s = evidence_status(e["valid_until"], today)
        if s in ("expired", "expiring"):
            expiring_evidence.append({"id": e["id"], "title": e["title"],
                                      "valid_until": e["valid_until"], "status": s})

    # vendor security assessments expire too (D-MOAT extended to third parties, M10b) —
    # a lapsed vendor review is not current assurance, so it joins the same queue.
    asm, tp = t("third_party_assessments"), t("third_parties")
    expiring_assessments = []
    for row in conn.execute(
            select(asm.c.id, asm.c.expires_at, asm.c.outcome, tp.c.name.label("third_party_name"))
            .join(tp, asm.c.third_party_id == tp.c.id)
            .where(asm.c.tenant_id == tid)).mappings():
        s = evidence_status(row["expires_at"], today)
        if s in ("expired", "expiring"):
            expiring_assessments.append({"id": row["id"], "third_party_name": row["third_party_name"],
                                         "expires_at": row["expires_at"], "outcome": row["outcome"],
                                         "status": s})

    # Documents due for review. Post-pivot these live in `documents`; the legacy `policies`
    # table is transitional (schema.sql: "drop at end of M9"). Read BOTH, but skip any legacy
    # policy that has already been folded into a document (documents.legacy_policy_id) so a
    # migrated policy isn't counted twice.
    doc, pol = t("documents"), t("policies")
    documents_due = []
    for d in conn.execute(select(doc).where(doc.c.tenant_id == tid,
                                            doc.c.status == "ACTIVE")).mappings():
        s = review_status(d["next_review_at"], today)
        if s in ("overdue", "due_soon"):
            documents_due.append({"id": d["id"], "title": d["title"], "kind": "document",
                                  "next_review_at": d["next_review_at"], "review_status": s})
    migrated = set(conn.execute(select(doc.c.legacy_policy_id).where(
        doc.c.tenant_id == tid, doc.c.legacy_policy_id.isnot(None))).scalars())
    for p in conn.execute(select(pol).where(pol.c.tenant_id == tid,
                                            pol.c.status == "active")).mappings():
        if p["id"] in migrated:
            continue
        s = review_status(p["next_review_at"], today)
        if s in ("overdue", "due_soon"):
            documents_due.append({"id": p["id"], "title": p["title"], "kind": "policy",
                                  "next_review_at": p["next_review_at"], "review_status": s})

    open_asks = [dict(x) for x in conn.execute(
        select(r.c.id, r.c.assessment_id, q.c.number, q.c.text, a.c.bank_name)
        .select_from(r).join(a, r.c.assessment_id == a.c.id)
        .join(q, r.c.question_id == q.c.id)
        .where(a.c.tenant_id == tid, r.c.workflow_status == "ask_pending")
        .limit(20)).mappings()]

    # #31: training rows come from v_work_queue, the view built for exactly this queue. The
    # explicit tenant filter keeps this correct whether or not the view is security_invoker yet
    # (#55 switches it): a view still running as its owner would otherwise return every tenant.
    training_due = []
    if ("training", "view") in load_permissions(user):
        training_due = [dict(x) for x in conn.execute(text(
            "SELECT w.entity_id AS id, w.title, w.due_on, ta.status, p.full_name "
            "FROM v_work_queue w "
            "JOIN training_assignments ta ON ta.id = w.entity_id AND ta.tenant_id = w.tenant_id "
            "JOIN people p ON p.id = w.owner_person_id AND p.tenant_id = w.tenant_id "
            "WHERE w.tenant_id = :t AND w.kind = 'training_due' "
            "AND (w.due_on IS NULL OR substr(w.due_on, 1, 10) <= :h) "
            "ORDER BY ta.status = 'OVERDUE' DESC, w.due_on NULLS LAST, p.full_name LIMIT 50"),
            {"t": tid, "h": add_days(today, TRAINING_QUEUE_DAYS)}).mappings()]

    return {
        "kpis": kpis,
        "assurance": _assurance(conn, user, today),
        "privacy": _privacy(conn, user, today),
        "readiness_by_bank": readiness,
        "queues": {
            "overdue_tasks": overdue_tasks,
            "expiring_evidence": sorted(expiring_evidence,
                                        key=lambda x: x["valid_until"] or "9999"),
            "expiring_assessments": sorted(expiring_assessments,
                                           key=lambda x: x["expires_at"] or "9999"),
            "documents_due": sorted(documents_due,
                                    key=lambda x: x["next_review_at"] or "9999"),
            "open_auditor_asks": open_asks,
            "training_due": training_due,
        },
    }


def _assurance(conn, user: Principal, today: str) -> dict:
    """[1.4.0, #37] The four security-assurance counts. Each is null unless the caller may view
    its module, so the dashboard never shows a number for a register the caller cannot open."""
    tid = user.tenant_id
    perms = load_permissions(user)
    out: dict = {"failing_control_tests": None, "drifted_control_tests_7d": None,
                 "vulns_past_sla": None, "certificates_expiring_30d": None,
                 "certificates_expired": None, "overdue_risk_treatments": None}
    if ("control_tests", "view") in perms:
        from api.control_tests import engine as ct_engine
        c = ct_engine.counts(conn, tid)
        out["failing_control_tests"] = c["failing"]
        out["drifted_control_tests_7d"] = c["drifted_7d"]
    if ("vulnerabilities", "view") in perms:
        from api.domain.vulnerabilities import OPEN_STATUSES
        v = t("vulnerabilities")
        by = dict(conn.execute(select(v.c.severity, func.count()).where(
            v.c.tenant_id == tid, v.c.status.in_(OPEN_STATUSES),
            v.c.severity.in_(("CRITICAL", "HIGH")), v.c.sla_due_at.isnot(None),
            func.substr(v.c.sla_due_at, 1, 10) < today).group_by(v.c.severity)).all())
        out["vulns_past_sla"] = {"total": sum(by.values()), "critical": by.get("CRITICAL", 0),
                                 "high": by.get("HIGH", 0)}
    if ("certificates", "view") in perms:
        cl = t("certificates_licenses")
        day = func.substr(cl.c.expiry_date, 1, 10)
        live = (cl.c.tenant_id == tid, cl.c.lifecycle_status == "ACTIVE", cl.c.expiry_date.isnot(None))
        out["certificates_expiring_30d"] = conn.execute(select(func.count()).where(
            *live, day >= today, day <= add_days(today, 30))).scalar()
        out["certificates_expired"] = conn.execute(select(func.count()).where(
            *live, day < today)).scalar()
    if ("risks", "view") in perms:
        rta = t("risk_treatment_actions")
        out["overdue_risk_treatments"] = conn.execute(select(func.count()).where(
            rta.c.tenant_id == tid, rta.c.status.in_(("PLANNED", "IN_PROGRESS")),
            rta.c.due_at.isnot(None), func.substr(rta.c.due_at, 1, 10) < today)).scalar()
    return out


def _privacy(conn, user: Principal, today: str) -> dict | None:
    """[1.5.0 #34] The Privacy card: open / overdue / due-this-week rights requests and DPIAs
    awaiting sign-off, from v_work_queue. Null unless the caller holds privacy.view. The explicit
    tenant filter keeps this right whatever the view's security mode (the #31 rule above)."""
    if ("privacy", "view") not in load_permissions(user):
        return None
    tid = user.tenant_id
    rows = [dict(x) for x in conn.execute(text(
        "SELECT w.kind, w.entity_id AS id, w.title, w.due_on, p.full_name AS owner_name "
        "FROM v_work_queue w "
        "LEFT JOIN people p ON p.id = w.owner_person_id AND p.tenant_id = w.tenant_id "
        "WHERE w.tenant_id = :t AND w.kind IN ('rights_request_due', 'dpia_signoff') "
        "ORDER BY w.due_on NULLS LAST, w.title"), {"t": tid}).mappings()]
    week = add_days(today, 7)
    requests, signoffs = [], []
    for r in rows:
        day = (r["due_on"] or "")[:10]
        if r["kind"] == "rights_request_due":
            r["status"] = "overdue" if day and day < today else (
                "due_soon" if day and day <= week else "open")
            requests.append(r)
        else:
            signoffs.append(r)
    return {
        "open_requests": len(requests),
        "overdue_requests": sum(1 for r in requests if r["status"] == "overdue"),
        "due_7d_requests": sum(1 for r in requests if r["status"] == "due_soon"),
        "dpias_awaiting_signoff": len(signoffs),
        "requests": requests[:20],
        "dpia_signoffs": signoffs[:20],
    }
