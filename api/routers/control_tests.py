"""Compliance → Control tests (#37): automated checks that prove a control still works.

The catalogue is code (api/control_tests/catalog); every organisation gets its rows lazily on
the first list (or the scheduler's first pass), so there is no signup hook and no create/delete
route. Static paths (`/drift`, `/report.pdf`, `/runs.csv`) are declared before `/{test_id}` so
they are never taken for an id.

  view     list, detail, run history, drift feed, PDF report, runs CSV; custom checks, their
           templates and query history (#92)
  add      author a custom Fleet / osquery check, or change its query or OS list (#92, Admin)
  edit     settings, control links, Run now, Run all (#97); a custom check's name, text,
           severity and enabled flag, and pushing it to the bundled Fleet now (#92)
  delete   delete a custom check (#92, Admin)
  approve  grant or revoke an exception (≤ 90 days) — silences alerts and findings, so Admin only

Custom checks (#92) live under the static `/custom` paths, declared before `/{test_id}` too.
"""

from __future__ import annotations

import csv
import datetime as dt
import functools
import io
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response
from pydantic import Field
from sqlalchemy import and_, delete, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.control_tests import catalog, engine as ct_engine
from api.control_tests.sources import SOURCE_LABELS
from api.core import activity
from api.core.auth import Principal
from api.core.database import engine, t
from api.core.logging import logger
from api.core.permissions import load_permissions, require
from api.core.util import StrictModel, add_days, now_iso
from api.domain import custom_checks, osquery_guard, osquery_templates  # [1.6.0 #92]
from api.rendering.filenames import attachment

router = APIRouter(prefix="/control-tests", tags=["control-tests"])

RESULTS = ("PASS", "FAIL", "ERROR", "SKIP")
MAX_INTERVAL_MINUTES = 43200          # 30 days
RESULT_LABEL = {"PASS": "Pass", "FAIL": "Fail", "ERROR": "Error", "SKIP": "Skipped", None: "Not run"}


def _safe(what: str):
    """The api/CLAUDE.md route pattern: intentional HTTP errors pass through unchanged; anything
    else is logged in full and answered with a generic 500 that leaks nothing."""
    def wrap(fn):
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


def _own(conn, tenant_id: str, test_id: str) -> dict:
    row = ct_engine.get_test(conn, tenant_id, test_id)
    if row is None:
        raise HTTPException(404, "control test not found")
    return row


def _date_arg(value: str | None, name: str) -> str | None:
    if not value:
        return None
    try:
        return dt.date.fromisoformat(value[:10]).isoformat()
    except ValueError:
        raise HTTPException(400, f"{name} must be a date (YYYY-MM-DD)") from None


# ── shaping ─────────────────────────────────────────────────────────────────────────────

def _rows(conn, tenant_id: str, *, control_id=None, source_type=None, result=None, enabled=None,
          drifted_since=None, test_id=None) -> list[dict]:
    ct, ctc, ppl = t("control_tests"), t("control_test_controls"), t("people")
    stmt = (select(ct, ppl.c.full_name.label("owner_name"))
            .select_from(ct.outerjoin(ppl, and_(ppl.c.id == ct.c.owner_person_id,
                                                ppl.c.tenant_id == ct.c.tenant_id)))
            .where(ct.c.tenant_id == tenant_id))
    if test_id:
        stmt = stmt.where(ct.c.id == test_id)
    if control_id:
        stmt = stmt.where(ct.c.id.in_(select(ctc.c.test_id).where(
            ctc.c.tenant_id == tenant_id, ctc.c.control_id == control_id)))
    if source_type:
        stmt = stmt.where(ct.c.source_type == source_type)
    if result == "NONE":
        stmt = stmt.where(ct.c.last_result.is_(None))
    elif result:
        stmt = stmt.where(ct.c.last_result == result)
    if enabled is not None:
        stmt = stmt.where(ct.c.enabled.is_(enabled))
    if drifted_since:
        stmt = stmt.where(ct.c.last_drift_at >= drifted_since)
    rows = [dict(r) for r in conn.execute(stmt.order_by(ct.c.source_type, ct.c.name)).mappings()]
    if not rows:
        return []
    ids = [r["id"] for r in rows]
    c, f, ctf, runs = t("controls"), t("findings"), t("control_test_findings"), t("control_test_runs")
    links: dict[str, list[dict]] = {}
    for x in conn.execute(select(ctc.c.test_id, c.c.id, c.c.code, c.c.statement, c.c.status)
                          .select_from(ctc.join(c, and_(c.c.id == ctc.c.control_id,
                                                        c.c.tenant_id == ctc.c.tenant_id)))
                          .where(ctc.c.tenant_id == tenant_id, ctc.c.test_id.in_(ids))
                          .order_by(c.c.code)).mappings():
        links.setdefault(x["test_id"], []).append(
            {"id": x["id"], "code": x["code"], "statement": x["statement"], "status": x["status"]})
    findings = {x["test_id"]: {"id": x["id"], "reference": x["reference"], "status": x["status"],
                               "opened_at": x["opened_at"]}
                for x in conn.execute(
                    select(ctf.c.test_id, ctf.c.opened_at, f.c.id, f.c.reference, f.c.status)
                    .select_from(ctf.join(f, and_(f.c.id == ctf.c.finding_id,
                                                  f.c.tenant_id == ctf.c.tenant_id)))
                    .where(ctf.c.tenant_id == tenant_id, ctf.c.test_id.in_(ids),
                           ctf.c.resolved_at.is_(None))).mappings()}
    latest: dict[str, dict] = {}
    for x in conn.execute(
            select(runs.c.id, runs.c.test_id, runs.c.result, runs.c.summary, runs.c.started_at,
                   runs.c.is_drift, runs.c.details, runs.c.suppressed_by_exception_id)
            .distinct(runs.c.test_id)
            .where(runs.c.tenant_id == tenant_id, runs.c.test_id.in_(ids))
            .order_by(runs.c.test_id, runs.c.started_at.desc(), runs.c.seq.desc())).mappings():
        latest[x["test_id"]] = {"id": x["id"], "result": x["result"], "summary": x["summary"],
                                "started_at": x["started_at"], "is_drift": x["is_drift"],
                                "suppressed": bool(x["suppressed_by_exception_id"]),
                                "failing_total": (x["details"] or {}).get("failing_total", 0)}
    exc = ct_engine.active_exceptions(conn, tenant_id, now_iso())
    out = []
    for r in rows:
        d = catalog.get(r["test_key"])
        out.append({
            **r, "source_label": SOURCE_LABELS.get(r["source_type"], r["source_type"]),
            "in_catalog": d is not None,
            "effective_parameters": d.params(r["parameters"]) if d else {},
            "controls": links.get(r["id"], []),
            "exception": ({k: exc[r["id"]][k] for k in ("id", "reason", "expires_at", "created_at")}
                          if r["id"] in exc else None),
            "open_finding": findings.get(r["id"]),
            "latest_run": latest.get(r["id"]),
        })
    return out


def _run_out(r: dict) -> dict:
    return {k: r[k] for k in ("id", "test_id", "triggered_by", "started_at", "finished_at", "result",
                              "previous_result", "is_drift", "summary", "details", "failing_refs",
                              "source_connector_ids", "suppressed_by_exception_id") if k in r}


# ── list and the static views (before /{test_id}) ───────────────────────────────────────

@router.get("")
@_safe("list control tests")
def list_tests(control_id: str | None = Query(None), source_type: str | None = Query(None),
               result: str | None = Query(None, pattern="^(PASS|FAIL|ERROR|SKIP|NONE)$"),
               enabled: bool | None = Query(None), drifted_since: str | None = Query(None),
               user: Principal = Depends(require("control_tests", "view"))):
    since = _date_arg(drifted_since, "drifted_since")
    with engine.begin() as conn:
        ct_engine.ensure_catalog(conn, user.tenant_id)
        return _rows(conn, user.tenant_id, control_id=control_id, source_type=source_type,
                     result=result, enabled=enabled, drifted_since=since)


@router.post("/run-all", status_code=202)
@_safe("run all control tests")
def run_all(background: BackgroundTasks,
            user: Principal = Depends(require("control_tests", "edit"))):
    """Queue every enabled test to run now, one after another, as MANUAL runs: findings, alerts
    and drift behave exactly as on schedule. 409 while this organisation's previous Run all is
    still going. The runs happen after the response (BackgroundTasks); the list shows them."""
    lock = ct_engine.try_lock_run_all(user.tenant_id)
    if lock is None:
        raise HTTPException(409, "Run all is already in progress for this organisation — wait "
                                 "for it to finish")
    try:
        with engine.begin() as conn:
            ct_engine.ensure_catalog(conn, user.tenant_id)
            ids = ct_engine.enabled_test_ids(conn, user.tenant_id)
        if ids:
            background.add_task(ct_engine.run_all, user.tenant_id, ids, lock=lock,
                                actor_user_id=user.user_id)
    except Exception:
        ct_engine.unlock_run_all(lock, user.tenant_id)
        raise
    if not ids:
        ct_engine.unlock_run_all(lock, user.tenant_id)
    return {"queued": len(ids)}


@router.get("/drift")
@_safe("control test drift feed")
def drift_feed(since: str | None = Query(None), limit: int = Query(200, ge=1, le=1000),
               user: Principal = Depends(require("control_tests", "view"))):
    """Every drift run since a date (default: the last 30 days), newest first."""
    start = _date_arg(since, "since") or add_days(now_iso()[:10], -30)
    runs, ct = t("control_test_runs"), t("control_tests")
    with engine.connect() as conn:
        return [dict(r) for r in conn.execute(
            select(runs.c.id, runs.c.test_id, runs.c.started_at, runs.c.result,
                   runs.c.previous_result, runs.c.summary, ct.c.name, ct.c.test_key,
                   ct.c.source_type)
            .select_from(runs.join(ct, and_(ct.c.id == runs.c.test_id, ct.c.tenant_id == runs.c.tenant_id)))
            .where(runs.c.tenant_id == user.tenant_id, runs.c.is_drift.is_(True),
                   runs.c.started_at >= start)
            .order_by(runs.c.started_at.desc(), runs.c.seq.desc()).limit(limit)).mappings()]


def _md(v) -> str:
    return (str(v) if v is not None else "").replace("\\", "\\\\").replace("|", "\\|") \
        .replace("\n", " ") or "—"


@router.get("/report.pdf")
@_safe("control test report pdf")
def report_pdf(user: Principal = Depends(require("control_tests", "view"))):
    from api.rendering import branding, render
    today = now_iso()[:10]
    since = add_days(today, -30)
    with engine.begin() as conn:
        ct_engine.ensure_catalog(conn, user.tenant_id)
        rows = _rows(conn, user.tenant_id)
        counts = ct_engine.counts(conn, user.tenant_id)
        runs, ct = t("control_test_runs"), t("control_tests")
        drift = [dict(r) for r in conn.execute(
            select(runs.c.started_at, runs.c.result, runs.c.summary, ct.c.name)
            .select_from(runs.join(ct, and_(ct.c.id == runs.c.test_id, ct.c.tenant_id == runs.c.tenant_id)))
            .where(runs.c.tenant_id == user.tenant_id, runs.c.is_drift.is_(True),
                   runs.c.started_at >= since)
            .order_by(runs.c.started_at.desc()).limit(500)).mappings()]
        lh = branding.letterhead(conn, user.tenant_id)
    parts = [
        f"Generated {today}. Automated checks that prove each control is still working, run "
        "against the data AuditRail's integrations collect. A pass that turns into a fail is "
        "**drift**.", "",
        "## Summary", "",
        "| Passing | Failing | Errors | Skipped (no source) | Drifted (7 days) | Exceptions active |",
        "|---|---|---|---|---|---|",
        f"| {counts['passing']} | {counts['failing']} | {counts['errors']} | {counts['skipped']} | "
        f"{counts['drifted_7d']} | {counts['exceptions_active']} |", "",
        "## Tests", "",
        "| Test | Source | Controls | Last result | Last run | Last drift | Exception | Open finding |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        exc = f"until {r['exception']['expires_at'][:10]}" if r["exception"] else ""
        state = RESULT_LABEL.get(r["last_result"], r["last_result"]) + ("" if r["enabled"] else " (disabled)")
        parts.append(
            f"| {_md(r['name'])} | {_md(r['source_label'])} | "
            f"{_md(', '.join(c['code'] for c in r['controls']))} | {_md(state)} | "
            f"{_md((r['last_run_at'] or '')[:16].replace('T', ' '))} | "
            f"{_md((r['last_drift_at'] or '')[:10])} | {_md(exc)} | "
            f"{_md((r['open_finding'] or {}).get('reference'))} |")
    parts += ["", "## Drift in the last 30 days", ""]
    if drift:
        parts += ["| When | Test | Now | What changed |", "|---|---|---|---|"]
        for d in drift:
            parts.append(f"| {_md(d['started_at'][:16].replace('T', ' '))} | {_md(d['name'])} | "
                         f"{_md(RESULT_LABEL.get(d['result']))} | {_md(d['summary'])} |")
    else:
        parts.append("No drift in the last 30 days.")
    failing = [r for r in rows if r["last_result"] == "FAIL" and r["latest_run"]]
    if failing:
        parts += ["", "## Failing now", ""]
        for r in failing:
            parts.append(f"- **{_md(r['name'])}** — {_md(r['latest_run']['summary'])}")
    pdf, _engine = render.render_pdf(
        title="Automated control tests report", body_md="\n".join(parts),
        classification="INTERNAL", version_label=today, status="REPORT",
        org=lh["org"], logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"], logo_h=lh["height"])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="control_test.report_exported", entity_type="control_test",
                 detail={"format": "pdf", "tests": len(rows)})
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(f"control-tests-{today}.pdf")})


def _csv_cell(v) -> str:
    s = "" if v is None else str(v)
    # A cell a spreadsheet would run as a formula is exported as text.
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@router.get("/runs.csv")
@_safe("control test runs csv")
def runs_csv(test_id: str | None = Query(None), since: str | None = Query(None),
             user: Principal = Depends(require("control_tests", "view"))):
    start = _date_arg(since, "since")
    runs, ct = t("control_test_runs"), t("control_tests")
    with engine.connect() as conn:
        if test_id:
            _own(conn, user.tenant_id, test_id)
        stmt = (select(runs, ct.c.test_key, ct.c.name)
                .select_from(runs.join(ct, and_(ct.c.id == runs.c.test_id, ct.c.tenant_id == runs.c.tenant_id)))
                .where(runs.c.tenant_id == user.tenant_id))
        if test_id:
            stmt = stmt.where(runs.c.test_id == test_id)
        if start:
            stmt = stmt.where(runs.c.started_at >= start)
        rows = [dict(r) for r in conn.execute(
            stmt.order_by(runs.c.started_at.desc(), runs.c.seq.desc()).limit(20000)).mappings()]
    head = ["started_at", "test_key", "test", "result", "previous_result", "drift", "suppressed_by_exception",
            "triggered_by", "failing_items", "summary"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(head)
    for r in rows:
        w.writerow([_csv_cell(x) for x in (
            r["started_at"], r["test_key"], r["name"], r["result"], r["previous_result"] or "",
            "yes" if r["is_drift"] else "no", r["suppressed_by_exception_id"] or "",
            r["triggered_by"], (r["details"] or {}).get("failing_total", 0), r["summary"])])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="control_test.report_exported", entity_type="control_test",
                 entity_id=test_id, detail={"format": "csv", "rows": len(rows)})
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(f"control-test-runs-{now_iso()[:10]}.csv")})


# ── custom Fleet / osquery checks (#92) — static /custom paths, before /{test_id} ────────
# [1.6.0 #92 routes]
# A custom check owns one control test (test_key custom_fleet.<slug>). Authoring or changing
# its SQL needs `add` (Admin by default, Decision 7: it runs on every enrolled host); name,
# text, links, enable/disable and a Fleet push are `edit`; delete is `delete`. Activity entries
# carry the query's sha256, never its text.

class CustomCheckIn(StrictModel):
    name: str | None = Field(None, max_length=200)
    slug: str | None = Field(None, max_length=48)
    description: str | None = Field(None, max_length=4000)
    resolution: str | None = Field(None, max_length=4000)
    platforms: list[str] | None = Field(None, max_length=3)
    severity: str | None = Field(None, pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")
    query: str | None = Field(None, max_length=20000)
    template_key: str | None = Field(None, max_length=64)
    template_params: dict | None = None
    enabled: bool | None = None
    control_ids: list[str] | None = None
    owner_person_id: str | None = None
    interval_minutes: int | None = Field(None, ge=60, le=MAX_INTERVAL_MINUTES)
    auto_create_finding: bool | None = None
    finding_due_days: int | None = Field(None, ge=1, le=365)


class CustomValidateIn(StrictModel):
    query: str | None = Field(None, max_length=20000)
    template_key: str | None = Field(None, max_length=64)
    template_params: dict | None = None


def _custom_err(e: Exception):
    if isinstance(e, custom_checks.CustomCheckError):
        return HTTPException(e.status, e.message)
    if isinstance(e, osquery_guard.GuardError):
        return HTTPException(400, "The query is not allowed: " + "; ".join(e.problems))
    if isinstance(e, osquery_templates.TemplateError):
        return HTTPException(400, str(e))
    return None


def _render(body) -> tuple[osquery_guard.Checked, dict]:
    """(guarded query, what the template filled in) for a body that has a template or SQL."""
    filled: dict = {}
    if body.template_key:
        filled = osquery_templates.render(body.template_key, body.template_params)
        query = filled["query"]
    else:
        query = body.query
    return osquery_guard.check(query), filled


def _own_custom(conn, tenant_id: str, check_id: str) -> dict:
    chk = custom_checks.get(conn, tenant_id, check_id)
    if chk is None:
        raise HTTPException(404, "custom check not found")
    return chk


def _custom_out(conn, tenant_id: str, chk: dict, *, hosts: bool = False) -> dict:
    out = {k: chk[k] for k in ("id", "slug", "name", "description", "resolution", "platforms",
                               "severity", "query", "template_key", "template_params", "enabled",
                               "control_test_id", "fleet_policy_id", "fleet_synced_at",
                               "fleet_sync_error", "deleted_at", "created_at", "updated_at",
                               "created_by_user_id", "updated_by_user_id", "interval_minutes",
                               "owner_person_id", "auto_create_finding", "last_result", "last_run_at",
                               "test_key")}
    out.update(fleet_name=custom_checks.fleet_name(chk["slug"]), check_key=custom_checks.check_key(chk["slug"]),
               fleet_status=custom_checks.fleet_status(chk),
               query_sha256=osquery_guard.sha256(chk["query"]),
               pass_semantics=osquery_guard.PASS_SEMANTICS)
    if hosts:
        out["hosts"] = [{k: r[k] for k in ("host_id", "hostname", "platform", "os_version", "result",
                                            "checked_at", "first_failed_at", "connector_id", "host_status")}
                        for r in custom_checks.host_results(conn, tenant_id, chk)]
        out["versions"] = len(custom_checks.versions(conn, tenant_id, chk["id"]))
    return out


@router.get("/custom/templates")
@_safe("custom check templates")
def custom_templates(user: Principal = Depends(require("control_tests", "view"))):
    return {"templates": [tpl.public() for tpl in osquery_templates.TEMPLATES],
            "pass_semantics": osquery_guard.PASS_SEMANTICS,
            "max_query_bytes": osquery_guard.MAX_QUERY_BYTES,
            "platforms": [{"value": p, "label": custom_checks.PLATFORM_LABEL[p]} for p in custom_checks.PLATFORMS],
            "severities": list(custom_checks.SEVERITIES)}


@router.post("/custom/validate")
@_safe("validate custom check")
def custom_validate(body: CustomValidateIn, user: Principal = Depends(require("control_tests", "add"))):
    """A dry run of the guardrails (and of the template), with nothing stored or pushed."""
    try:
        checked, filled = _render(body)
    except (osquery_guard.GuardError, osquery_templates.TemplateError) as e:
        problems = e.problems if isinstance(e, osquery_guard.GuardError) else [str(e)]
        return {"ok": False, "problems": problems, "query": None, "sha256": None}
    return {"ok": True, "problems": [], "query": checked.query, "sha256": checked.sha256,
            "tables": checked.tables, "pass_semantics": osquery_guard.PASS_SEMANTICS,
            **({k: filled[k] for k in ("platforms", "name", "description", "resolution", "severity")}
               if filled else {})}


@router.get("/custom")
@_safe("list custom checks")
def custom_list(include_deleted: bool = Query(False),
                user: Principal = Depends(require("control_tests", "view"))):
    with engine.connect() as conn:
        return [_custom_out(conn, user.tenant_id, c)
                for c in custom_checks.list_checks(conn, user.tenant_id, include_deleted=include_deleted)]


@router.post("/custom", status_code=201)
@_safe("create custom check")
def custom_create(body: CustomCheckIn, user: Principal = Depends(require("control_tests", "add"))):
    tid = user.tenant_id
    try:
        checked, filled = _render(body)
        name = (body.name or filled.get("name") or "").strip()
        if not name:
            raise HTTPException(400, "give the check a name")
        data = {"name": name, "slug": body.slug,
                "description": body.description if body.description is not None else filled.get("description"),
                "resolution": body.resolution if body.resolution is not None else filled.get("resolution"),
                "platforms": body.platforms or filled.get("platforms") or [],
                "severity": body.severity or filled.get("severity") or "MEDIUM", "checked": checked,
                "template_key": body.template_key or None,
                "template_params": filled.get("template_params") or {},
                "enabled": True if body.enabled is None else body.enabled,
                "control_ids": body.control_ids or [], "owner_person_id": body.owner_person_id,
                "interval_minutes": body.interval_minutes, "finding_due_days": body.finding_due_days,
                "auto_create_finding": True if body.auto_create_finding is None else body.auto_create_finding}
        with engine.begin() as conn:
            chk = custom_checks.create(conn, tid, user.user_id, data)
            out = _custom_out(conn, tid, chk)
    except HTTPException:
        raise
    except Exception as e:
        mapped = _custom_err(e)
        if mapped is None:
            raise
        raise mapped from None
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="custom_check.created",
                 entity_type="custom_check", entity_id=out["id"],
                 detail={"slug": out["slug"], "control_test_id": out["control_test_id"],
                         "query_sha256": checked.sha256, "platforms": out["platforms"],
                         "template_key": out["template_key"], "severity": out["severity"]})
    return out


@router.get("/custom/{check_id}")
@_safe("custom check detail")
def custom_detail(check_id: str, user: Principal = Depends(require("control_tests", "view"))):
    with engine.connect() as conn:
        return _custom_out(conn, user.tenant_id, _own_custom(conn, user.tenant_id, check_id), hosts=True)


@router.patch("/custom/{check_id}")
@_safe("update custom check")
def custom_update(check_id: str, body: CustomCheckIn,
                  user: Principal = Depends(require("control_tests", "edit"))):
    tid = user.tenant_id
    sent = body.model_fields_set
    touches_query = bool(sent & {"query", "template_key", "template_params", "platforms"})
    if touches_query and ("control_tests", "add") not in load_permissions(user):
        raise HTTPException(403, "Changing a custom check's query or operating systems needs the "
                                 "Control tests add permission (Admin by default).")
    if "slug" in sent:
        raise HTTPException(400, "a check's identifier cannot change")
    for k in ("name", "enabled", "severity", "interval_minutes", "auto_create_finding", "finding_due_days"):
        if k in sent and getattr(body, k) is None:
            raise HTTPException(400, f"{k} cannot be empty")
    try:
        with engine.begin() as conn:
            chk = _own_custom(conn, tid, check_id)
            changes = {k: getattr(body, k) for k in sent if k not in ("query", "template_key", "template_params")}
            if "name" in changes:
                changes["name"] = changes["name"].strip()
                if not changes["name"]:
                    raise HTTPException(400, "give the check a name")
            if sent & {"query", "template_key", "template_params"}:
                if "template_key" in sent or "template_params" in sent:
                    key = body.template_key if "template_key" in sent else chk["template_key"]
                    params = body.template_params if "template_params" in sent else chk["template_params"]
                    probe = CustomValidateIn(template_key=key, template_params=params,
                                             query=body.query if not key else None)
                else:
                    probe = CustomValidateIn(query=body.query)
                checked, filled = _render(probe)
                changes["checked"] = checked
                changes["template_key"] = probe.template_key or None
                changes["template_params"] = filled.get("template_params") or {}
                if filled and "platforms" not in sent:
                    changes["platforms"] = filled["platforms"]
            row, changed, query_changed = custom_checks.update(conn, tid, chk, user.user_id, changes)
            out = _custom_out(conn, tid, row)
    except HTTPException:
        raise
    except Exception as e:
        mapped = _custom_err(e)
        if mapped is None:
            raise
        raise mapped from None
    if changed:
        activity.log(tenant_id=tid, actor_user_id=user.user_id, action="custom_check.updated",
                     entity_type="custom_check", entity_id=check_id,
                     detail={"slug": out["slug"], "changed": changed, "query_changed": query_changed,
                             "query_sha256": out["query_sha256"]})
    return out


@router.delete("/custom/{check_id}")
@_safe("delete custom check")
def custom_delete(check_id: str, user: Principal = Depends(require("control_tests", "delete"))):
    """Removes the Fleet policy (now when the bundled Fleet answers, else at the next sync) and
    the host results; the control test, its runs and evidence and the query history stay."""
    tid = user.tenant_id
    try:
        with engine.begin() as conn:
            chk = _own_custom(conn, tid, check_id)
            row = custom_checks.soft_delete(conn, tid, chk, user.user_id)
    except HTTPException:
        raise
    except Exception as e:
        mapped = _custom_err(e)
        if mapped is None:
            raise
        raise mapped from None
    pushed = _try_push(tid)
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="custom_check.deleted",
                 entity_type="custom_check", entity_id=check_id,
                 detail={"slug": row["slug"], "control_test_id": row["control_test_id"],
                         "query_sha256": osquery_guard.sha256(row["query"]),
                         "fleet_policy_id": chk["fleet_policy_id"], "removed_from_fleet": pushed})
    return {"ok": True, "id": check_id, "removed_from_fleet": pushed}


def _try_push(tenant_id: str) -> bool:
    try:
        custom_checks.push_now(tenant_id)
        return True
    except custom_checks.CustomCheckError as e:
        logger.info(f"custom checks: push deferred to the next sync for tenant {tenant_id}: {e.message}")
        return False


@router.post("/custom/{check_id}/sync")
@_safe("push custom check")
def custom_sync(check_id: str, user: Principal = Depends(require("control_tests", "edit"))):
    """Push now instead of waiting for the next 15-minute sync. The bundled Fleet only."""
    tid = user.tenant_id
    with engine.connect() as conn:
        _own_custom(conn, tid, check_id)
    try:
        outcome = custom_checks.push_now(tid)
    except custom_checks.CustomCheckError as e:
        raise HTTPException(e.status, e.message) from None
    with engine.connect() as conn:
        out = _custom_out(conn, tid, _own_custom(conn, tid, check_id))
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="custom_check.synced",
                 entity_type="custom_check", entity_id=check_id,
                 detail={"slug": out["slug"], "query_sha256": out["query_sha256"],
                         "fleet_policy_id": out["fleet_policy_id"], "fleet_status": out["fleet_status"],
                         "created": outcome["created"], "updated": outcome["updated"],
                         "removed": outcome["removed"]})
    return out


@router.get("/custom/{check_id}/versions")
@_safe("custom check versions")
def custom_versions(check_id: str, user: Principal = Depends(require("control_tests", "view"))):
    with engine.connect() as conn:
        _own_custom(conn, user.tenant_id, check_id)
        return [{k: v[k] for k in ("id", "version", "seq", "query", "query_sha256", "platforms",
                                   "template_key", "template_params", "changed_by_user_id",
                                   "changed_by_name", "created_at")}
                for v in custom_checks.versions(conn, user.tenant_id, check_id)]


# ── one test ────────────────────────────────────────────────────────────────────────────

@router.get("/{test_id}")
@_safe("control test detail")
def test_detail(test_id: str, user: Principal = Depends(require("control_tests", "view"))):
    tid = user.tenant_id
    with engine.connect() as conn:
        _own(conn, tid, test_id)
        out = _rows(conn, tid, test_id=test_id)[0]
        d = catalog.get(out["test_key"])
        out["catalog"] = d.public() if d else None
        chk = custom_checks.by_test(conn, tid, test_id) if custom_checks.is_custom_key(out["test_key"]) else None
        out["custom"] = _custom_out(conn, tid, chk) if chk else None             # [1.6.0 #92]
        ex, users = t("control_test_exceptions"), t("users")
        rev = users.alias("rev")
        now = now_iso()
        out["exceptions"] = [{**dict(r), "active": r["revoked_at"] is None and r["expires_at"] > now}
                             for r in conn.execute(
            select(ex, users.c.full_name.label("created_by_name"), rev.c.full_name.label("revoked_by_name"))
            .select_from(ex.outerjoin(users, users.c.id == ex.c.created_by_user_id)
                         .outerjoin(rev, rev.c.id == ex.c.revoked_by_user_id))
            .where(ex.c.tenant_id == tid, ex.c.test_id == test_id)
            .order_by(ex.c.created_at.desc())).mappings()]
        ctf, f = t("control_test_findings"), t("findings")
        out["findings"] = [dict(r) for r in conn.execute(
            select(f.c.id, f.c.reference, f.c.title, f.c.status, f.c.due_at, ctf.c.opened_at,
                   ctf.c.resolved_at, ctf.c.last_failing_run_id)
            .select_from(ctf.join(f, and_(f.c.id == ctf.c.finding_id, f.c.tenant_id == ctf.c.tenant_id)))
            .where(ctf.c.tenant_id == tid, ctf.c.test_id == test_id)
            .order_by(ctf.c.opened_at.desc(), f.c.reference.desc())).mappings()]
    return out


class TestPatch(StrictModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(None, ge=60, le=MAX_INTERVAL_MINUTES)
    owner_person_id: str | None = None
    auto_create_finding: bool | None = None
    finding_due_days: int | None = Field(None, ge=1, le=365)
    count_error_as_drift: bool | None = None
    parameters: dict[str, int] | None = None
    control_ids: list[str] | None = None

    __test__ = False


@router.patch("/{test_id}")
@_safe("update control test")
def update_test(test_id: str, body: TestPatch,
                user: Principal = Depends(require("control_tests", "edit"))):
    tid = user.tenant_id
    sent = body.model_fields_set
    ct, ctc = t("control_tests"), t("control_test_controls")
    with engine.begin() as conn:
        row = _own(conn, tid, test_id)
        # [1.6.0 #92] a custom check's enabled flag lives on its own row too (it decides what is
        # in Fleet), so a toggle here goes through custom_checks, and a deleted one stays off.
        chk = custom_checks.by_test(conn, tid, test_id) if custom_checks.is_custom_key(row["test_key"]) else None
        if chk is not None and "enabled" in sent and body.enabled is not None:
            if chk["deleted_at"] and body.enabled:
                raise HTTPException(409, "this custom check was deleted and cannot be enabled")
            if not chk["deleted_at"]:
                custom_checks.update(conn, tid, chk, user.user_id, {"enabled": body.enabled})
        vals: dict = {}
        for k in ("enabled", "interval_minutes", "auto_create_finding", "finding_due_days",
                  "count_error_as_drift"):
            if k in sent:
                v = getattr(body, k)
                if v is None:
                    raise HTTPException(400, f"{k} cannot be empty")
                vals[k] = v
        if "owner_person_id" in sent:
            if body.owner_person_id and conn.execute(select(t("people").c.id).where(
                    t("people").c.id == body.owner_person_id,
                    t("people").c.tenant_id == tid)).first() is None:
                raise HTTPException(400, "owner not found")
            vals["owner_person_id"] = body.owner_person_id or None
        if "parameters" in sent:
            d = catalog.get(row["test_key"])
            known = {p.name: p for p in (d.parameters if d else ())}
            params = body.parameters or {}
            for name, v in params.items():
                p = known.get(name)
                if p is None:
                    raise HTTPException(400, f"{name} is not a setting of this test")
                if not p.minimum <= v <= p.maximum:
                    raise HTTPException(400, f"{p.label} must be between {p.minimum} and {p.maximum}")
            vals["parameters"] = params
        if vals.get("enabled") and not row["enabled"]:
            vals["next_run_at"] = now_iso()         # a re-enabled test runs on the next tick
        if vals:
            conn.execute(update(ct).where(ct.c.id == test_id, ct.c.tenant_id == tid).values(**vals))
        if "control_ids" in sent:
            wanted = sorted(set(body.control_ids or []))
            if wanted:
                c = t("controls")
                found = set(conn.execute(select(c.c.id).where(
                    c.c.tenant_id == tid, c.c.id.in_(wanted))).scalars())
                if found != set(wanted):
                    raise HTTPException(400, "one or more controls were not found")
            conn.execute(delete(ctc).where(ctc.c.tenant_id == tid, ctc.c.test_id == test_id,
                                           ctc.c.control_id.notin_(wanted or [""])))
            for cid in wanted:
                conn.execute(pg_insert(ctc).values(tenant_id=tid, test_id=test_id, control_id=cid)
                             .on_conflict_do_nothing())
        out = _rows(conn, tid, test_id=test_id)[0]
    changed = sorted(set(vals) - {"next_run_at"} | ({"control_ids"} & sent))
    if changed:
        activity.log(tenant_id=tid, actor_user_id=user.user_id, action="control_test.updated",
                     entity_type="control_test", entity_id=test_id,
                     detail={"test_key": row["test_key"], "changed": changed})
    return out


@router.post("/{test_id}/run", status_code=202)
@_safe("run control test")
def run_now(test_id: str, user: Principal = Depends(require("control_tests", "edit"))):
    eff = ct_engine.run_test(user.tenant_id, test_id, triggered_by="MANUAL")
    if eff is None:
        raise HTTPException(404, "control test not found")
    run = eff["run"]
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="control_test.run",
                 entity_type="control_test", entity_id=test_id,
                 detail={"run_id": run["id"], "result": run["result"], "drift": run["is_drift"]})
    return {"run": _run_out(run), "alerted": eff["alerted"], "finding_id": eff["finding_id"],
            "finding_created": eff["finding_created"], "finding_resolved": eff["finding_resolved"]}


@router.get("/{test_id}/runs")
@_safe("control test runs")
def list_runs(test_id: str, limit: int = Query(50, ge=1, le=500),
              user: Principal = Depends(require("control_tests", "view"))):
    runs = t("control_test_runs")
    with engine.connect() as conn:
        _own(conn, user.tenant_id, test_id)
        return [_run_out(dict(r)) for r in conn.execute(select(runs).where(
            runs.c.tenant_id == user.tenant_id, runs.c.test_id == test_id)
            .order_by(runs.c.started_at.desc(), runs.c.seq.desc()).limit(limit)).mappings()]


class ExceptionIn(StrictModel):
    reason: str = Field(min_length=3, max_length=2000)
    expires_at: str = Field(min_length=10, max_length=30)


@router.post("/{test_id}/exceptions", status_code=201)
@_safe("create control test exception")
def create_exception(test_id: str, body: ExceptionIn,
                     user: Principal = Depends(require("control_tests", "approve"))):
    tid = user.tenant_id
    now = now_iso()
    try:
        day = dt.date.fromisoformat(body.expires_at[:10])
    except ValueError:
        raise HTTPException(400, "expires_at must be a date (YYYY-MM-DD)") from None
    today = dt.date.fromisoformat(now[:10])
    if day <= today:
        raise HTTPException(400, "an exception must expire in the future")
    if day > today + dt.timedelta(days=ct_engine.MAX_EXCEPTION_DAYS):
        raise HTTPException(400, f"an exception can last at most {ct_engine.MAX_EXCEPTION_DAYS} days")
    reason = body.reason.strip()
    if len(reason) < 3:
        raise HTTPException(400, "give a reason for the exception")
    ex = t("control_test_exceptions")
    eid = str(uuid.uuid4())
    expires = f"{day.isoformat()}T23:59:59Z"
    with engine.begin() as conn:
        row = _own(conn, tid, test_id)
        if ct_engine.active_exception(conn, tid, test_id, now):
            raise HTTPException(409, "this test already has an active exception — revoke it first")
        conn.execute(insert(ex).values(id=eid, tenant_id=tid, test_id=test_id, reason=reason,
                                       expires_at=expires, created_by_user_id=user.user_id,
                                       created_at=now))
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="control_test.exception_granted",
                 entity_type="control_test", entity_id=test_id,
                 detail={"exception_id": eid, "test_key": row["test_key"], "expires_at": expires})
    return {"id": eid, "test_id": test_id, "reason": reason, "expires_at": expires,
            "created_at": now, "created_by_user_id": user.user_id, "revoked_at": None, "active": True}


@router.delete("/{test_id}/exceptions/{exception_id}")
@_safe("revoke control test exception")
def revoke_exception(test_id: str, exception_id: str,
                     user: Principal = Depends(require("control_tests", "approve"))):
    tid = user.tenant_id
    ex = t("control_test_exceptions")
    now = now_iso()
    with engine.begin() as conn:
        row = _own(conn, tid, test_id)
        cur = conn.execute(select(ex).where(ex.c.id == exception_id, ex.c.tenant_id == tid,
                                            ex.c.test_id == test_id)).mappings().first()
        if cur is None:
            raise HTTPException(404, "exception not found")
        if cur["revoked_at"] is not None:
            raise HTTPException(409, "this exception was already revoked")
        conn.execute(update(ex).where(ex.c.id == exception_id, ex.c.tenant_id == tid)
                     .values(revoked_at=now, revoked_by_user_id=user.user_id))
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="control_test.exception_revoked",
                 entity_type="control_test", entity_id=test_id,
                 detail={"exception_id": exception_id, "test_key": row["test_key"]})
    return {"ok": True, "id": exception_id, "revoked_at": now}
