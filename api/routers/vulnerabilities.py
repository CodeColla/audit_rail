"""#69 — the vulnerability register: imports, bundled scans, SLA, triage and the GRC links.

  • `/vulnerabilities` lists and filters the register; `/{id}` is one finding with its sightings
    and links. The rules (dedupe, SLA, auto-close, reopen) live in api.domain.vulnerabilities.
  • Report imports (`POST /imports`) parse inline, outside any transaction, then write the scan,
    the report-as-evidence and the findings in one. The same file twice is one scan (its
    sha256 is the scan's external id).
  • Bundled scans only touch targets on the organisation's approved allow-list; starting one,
    editing the allow-list, accepting a risk, marking a false positive and setting the SLA policy
    are `vulnerabilities.approve` (an Admin act).
  • One activity_log entry per import, scan or user action — never one per finding.
  • Severity in context (#95): `severity` is the effective grade, `scanner_severity` the scanner's.
    The grading rules (`/severity-rules`) are read with `view` and changed with `approve`; a rule
    change regrades nothing until someone with `approve` previews and runs `POST /regrade`. A
    person can override one finding's grade (`PATCH /{id}` severity, with a reason) or reset it.

Static paths are declared before `/{vuln_id}` so "summary", "export.csv", "scans", … are never
taken for an id. Every query filters on the caller's tenant even though RLS would too.
"""

from __future__ import annotations

import datetime as dt
import functools
import hashlib
import inspect
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import Field
from sqlalchemy import and_, delete, exists, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from api.core import activity, storage, webhooks
from api.core.auth import Principal
from api.core.config import settings
from api.core.database import engine, get_conn, t
from api.core.logging import logger
from api.core.permissions import MODULE_LABELS, load_permissions, require
from api.core.util import IsoDate, StrictModel, add_days, iso_or_none, now_iso
from api.domain import vapt
from api.domain import vapt_scope
from api.domain import vuln_reports as reports
from api.domain import vuln_severity as vsev
from api.domain import vulnerabilities as vm
from api.integrations import crypto
from api.integrations import vapt_runner as runner
from api.rendering.filenames import attachment

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])

MAX_IMPORT_BYTES = 25 * 1024 * 1024
FINDING_RATING = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "low"}
RISK_SCORE = {"CRITICAL": (4, 5), "HIGH": (4, 4), "MEDIUM": (3, 3), "LOW": (2, 2), "INFO": (1, 2)}
VAPT_CONNECTOR_NAME = "Bundled vulnerability scanner"
MANUAL_STATUSES = ("OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST", "CLOSED")


def _safe(what: str):
    """The api/CLAUDE.md route pattern, once: intentional HTTP errors pass through unchanged;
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


# ------------------------------------------------------------------ helpers

def _also(user: Principal, module: str, action: str) -> None:
    """A second permission on top of the route's own `require`."""
    if (module, action) not in load_permissions(user):
        raise HTTPException(403, f"You do not have permission to {action} "
                                 f"{MODULE_LABELS.get(module, module)}.")


def _can(user: Principal, module: str, action: str) -> bool:
    return (module, action) in load_permissions(user)


def _member_id(conn, user: Principal) -> str | None:
    if not user.user_id:
        return None
    m = t("tenant_members")
    return conn.execute(select(m.c.id).where(m.c.tenant_id == user.tenant_id,
                                             m.c.user_id == user.user_id)).scalar()


def _get(conn, tenant_id: str, vuln_id: str, *, lock: bool = False) -> dict:
    v = t("vulnerabilities")
    stmt = select(v).where(v.c.id == vuln_id, v.c.tenant_id == tenant_id)
    if lock:
        stmt = stmt.with_for_update()
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "vulnerability not found")
    return dict(row)


def _must_exist(conn, table: str, tenant_id: str, rid: str | None, what: str, *, code: int = 400) -> None:
    if rid is None:
        return
    tb = t(table)
    if conn.execute(select(tb.c.id).where(tb.c.id == rid, tb.c.tenant_id == tenant_id)).first() is None:
        raise HTTPException(code, f"{what} not found in this organisation")


def _today() -> str:
    return vm.today_utc()


def _split(value: str | None) -> list[str]:
    return [x.strip().upper() for x in (value or "").split(",") if x.strip()]


def _list_stmt(tenant_id: str, *, severity=None, status=None, asset_id=None, host=None,
               owner_person_id=None, source=None, overdue=False, sla=None, cve=None, q=None,
               scan_id=None):
    v, ppl, a, rl = t("vulnerabilities"), t("people"), t("assets"), t("vuln_severity_rules")
    stmt = (select(v, ppl.c.full_name.label("owner_name"), a.c.name.label("asset_name"),
                   rl.c.name.label("severity_rule_name"))
            .select_from(v.outerjoin(ppl, and_(ppl.c.id == v.c.owner_person_id,
                                               ppl.c.tenant_id == v.c.tenant_id))
                         .outerjoin(a, and_(a.c.id == v.c.asset_id, a.c.tenant_id == v.c.tenant_id))
                         .outerjoin(rl, and_(rl.c.id == v.c.severity_rule_id,
                                             rl.c.tenant_id == v.c.tenant_id)))
            .where(v.c.tenant_id == tenant_id))
    sev = _split(severity)
    if sev:
        bad = [s for s in sev if s not in vm.SEVERITIES]
        if bad:
            raise HTTPException(400, f"severity must be one of {', '.join(vm.SEVERITIES)}")
        stmt = stmt.where(v.c.severity.in_(sev))
    st = _split(status)
    if st:
        wanted: set[str] = set()
        for s in st:
            if s == "ACTIVE":                     # every status that still needs work
                wanted |= set(vm.OPEN_STATUSES)
            elif s in vm.STATUSES:
                wanted.add(s)
            else:
                raise HTTPException(400, f"status must be one of {', '.join(vm.STATUSES)} or ACTIVE")
        stmt = stmt.where(v.c.status.in_(sorted(wanted)))
    if asset_id:
        stmt = stmt.where(v.c.asset_id == asset_id)
    if host:
        h = f"%{host.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(v.c.host).like(h), func.lower(v.c.ip_address).like(h)))
    if owner_person_id == "none":
        stmt = stmt.where(v.c.owner_person_id.is_(None))
    elif owner_person_id:
        stmt = stmt.where(v.c.owner_person_id == owner_person_id)
    if source:
        stmt = stmt.where(v.c.rule_source == source.strip().lower())
    today = _today()
    if overdue or sla == "overdue":
        stmt = stmt.where(v.c.status.in_(vm.OPEN_STATUSES), v.c.sla_due_at.isnot(None),
                          func.substr(v.c.sla_due_at, 1, 10) < today)
    elif sla == "due_soon":
        stmt = stmt.where(v.c.status.in_(vm.OPEN_STATUSES), v.c.sla_due_at.isnot(None),
                          func.substr(v.c.sla_due_at, 1, 10) >= today,
                          func.substr(v.c.sla_due_at, 1, 10) <= add_days(today, settings.vuln_sla_warn_days))
    if cve:
        stmt = stmt.where(func.lower(func.array_to_string(v.c.cve_ids, " ")).like(f"%{cve.strip().lower()}%"))
    if q:
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(v.c.title).like(like), func.lower(v.c.host).like(like),
                              func.lower(v.c.ip_address).like(like),
                              func.lower(func.array_to_string(v.c.cve_ids, " ")).like(like),
                              func.lower(v.c.rule_id).like(like)))
    if scan_id:
        occ = t("vulnerability_occurrences")
        stmt = stmt.where(exists().where(occ.c.vulnerability_id == v.c.id, occ.c.scan_id == scan_id,
                                         occ.c.tenant_id == tenant_id))
    return stmt


def _decorate(row: dict, today: str) -> dict:
    out = dict(row)
    out["sla_state"] = vm.sla_state(out, today, settings.vuln_sla_warn_days)
    due = out.get("sla_due_at")
    out["days_to_sla"] = None
    if due and out["status"] in vm.OPEN_STATUSES:
        out["days_to_sla"] = (dt.date.fromisoformat(due[:10]) - dt.date.fromisoformat(today)).days
    if out.get("cvss_score") is not None:
        out["cvss_score"] = float(out["cvss_score"])
    return out


def _rows(conn, tenant_id: str, limit: int | None = None, **filters) -> list[dict]:
    v = t("vulnerabilities")
    rank = func.array_position(list(vm.SEVERITIES), v.c.severity)
    stmt = _list_stmt(tenant_id, **filters).order_by(
        rank, v.c.sla_due_at.asc().nullslast(), v.c.last_seen_at.desc())
    if limit:
        stmt = stmt.limit(limit)
    today = _today()
    return [_decorate(dict(r), today) for r in conn.execute(stmt).mappings()]


def _filters(severity: str | None = Query(None, description="comma-separated"),
             status: str | None = Query(None, description="comma-separated; ACTIVE = still open"),
             asset_id: str | None = Query(None), host: str | None = Query(None),
             owner_person_id: str | None = Query(None, description="a person id, or `none`"),
             source: str | None = Query(None, description="rule source: nessus, nuclei, …"),
             overdue: bool = Query(False), sla: str | None = Query(None, pattern="^(overdue|due_soon)$"),
             cve: str | None = Query(None), q: str | None = Query(None),
             scan_id: str | None = Query(None)) -> dict:
    return {"severity": severity, "status": status, "asset_id": asset_id, "host": host,
            "owner_person_id": owner_person_id, "source": source, "overdue": overdue, "sla": sla,
            "cve": cve, "q": q, "scan_id": scan_id}


# ------------------------------------------------------------------ register

@router.get("")
@_safe("list vulnerabilities")
def list_vulnerabilities(f: dict = Depends(_filters), limit: int = Query(1000, ge=1, le=5000),
                         user: Principal = Depends(require("vulnerabilities", "view")),
                         conn=Depends(get_conn)):
    return _rows(conn, user.tenant_id, limit=limit, **f)


@router.get("/summary")
@_safe("vulnerability summary")
def summary(user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    tid, today = user.tenant_id, _today()
    v, s = t("vulnerabilities"), t("vuln_scans")
    by_sev = vm.open_counts(conn, tid, today)
    by_status = {st: 0 for st in vm.STATUSES}
    for r in conn.execute(select(v.c.status, func.count()).where(v.c.tenant_id == tid)
                          .group_by(v.c.status)):
        by_status[r[0]] = r[1]
    soon = conn.execute(select(func.count()).where(
        v.c.tenant_id == tid, v.c.status.in_(vm.OPEN_STATUSES), v.c.sla_due_at.isnot(None),
        func.substr(v.c.sla_due_at, 1, 10) >= today,
        func.substr(v.c.sla_due_at, 1, 10) <= add_days(today, settings.vuln_sla_warn_days))).scalar()
    expiring = conn.execute(select(func.count()).where(
        v.c.tenant_id == tid, v.c.status == "RISK_ACCEPTED",
        func.substr(v.c.accepted_until, 1, 10) <= add_days(today, 30))).scalar()
    last_scan = conn.execute(select(func.max(s.c.scan_date)).where(
        s.c.tenant_id == tid, s.c.status == "COMPLETED")).scalar()
    unassigned = conn.execute(select(func.count()).where(
        v.c.tenant_id == tid, v.c.status.in_(vm.OPEN_STATUSES), v.c.owner_person_id.is_(None))).scalar()
    return {"by_severity": by_sev,
            "open_total": sum(x["open"] for x in by_sev.values()),
            "overdue_total": sum(x["overdue"] for x in by_sev.values()),
            "due_soon_total": soon, "unassigned_open": unassigned, "by_status": by_status,
            "accepted_expiring_30d": expiring, "last_scan_at": last_scan,
            "sla_days": vm.sla_days(conn, tid)}


def _export_name(ext: str) -> str:
    return f"vulnerabilities-{_today()}.{ext}"


@router.get("/export.csv")
@_safe("vulnerability export csv")
def export_csv(f: dict = Depends(_filters),
               user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    rows = _rows(conn, user.tenant_id, **f)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.exported", entity_type="vulnerability",
                 detail={"format": "csv", "rows": len(rows)})
    return Response(content=reports.to_csv(rows), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(_export_name("csv"))})


@router.get("/export.xlsx")
@_safe("vulnerability export xlsx")
def export_xlsx(f: dict = Depends(_filters),
                user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    rows = _rows(conn, user.tenant_id, **f)
    data = reports.to_xlsx(rows, summary=vm.open_counts(conn, user.tenant_id, _today()))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.exported", entity_type="vulnerability",
                 detail={"format": "xlsx", "rows": len(rows)})
    return Response(content=data,
                    media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": attachment(_export_name("xlsx"))})


@router.get("/sla-report.pdf")
@_safe("vulnerability sla report")
def sla_report(f: dict = Depends(_filters),
               user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    rows = _rows(conn, user.tenant_id, **f)
    pdf = reports.sla_report_pdf(conn, user.tenant_id, rows, vm.sla_policy(conn, user.tenant_id),
                                 _today())
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.exported", entity_type="vulnerability",
                 detail={"format": "sla_pdf", "rows": len(rows)})
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(f"vulnerability-sla-report-{_today()}.pdf")})


# ------------------------------------------------------------------ SLA policy

class SlaPut(StrictModel):
    """severity → days (1–3650) or null for "no SLA". `reset` restores severities to the
    built-in default (15/30/90/180/none) by removing the organisation's override."""
    days: dict[str, int | None] = Field(default_factory=dict)
    reset: list[str] = Field(default_factory=list)


@router.get("/sla-policies")
@_safe("get sla policies")
def get_sla(user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    pol = vm.sla_policy(conn, user.tenant_id)
    return {"policies": [{"severity": s, **pol[s]} for s in vm.SEVERITIES],
            "warn_days": settings.vuln_sla_warn_days}


@router.put("/sla-policies")
@_safe("put sla policies")
def put_sla(body: SlaPut, user: Principal = Depends(require("vulnerabilities", "approve"))):
    for s in list(body.days) + body.reset:
        if s not in vm.SEVERITIES:
            raise HTTPException(400, f"severity must be one of {', '.join(vm.SEVERITIES)}")
    for s, d in body.days.items():
        if d is not None and not 1 <= d <= 3650:
            raise HTTPException(400, f"{s}: days must be between 1 and 3650, or empty for no SLA")
    pol = t("vuln_sla_policies")
    with engine.begin() as conn:
        for s, d in body.days.items():
            if s in body.reset:
                continue
            stmt = pg_insert(pol).values(tenant_id=user.tenant_id, severity=s, days=d,
                                         updated_by_user_id=user.user_id, updated_at=now_iso())
            conn.execute(stmt.on_conflict_do_update(
                index_elements=["tenant_id", "severity"],
                set_={"days": d, "updated_by_user_id": user.user_id, "updated_at": now_iso()}))
        if body.reset:
            conn.execute(delete(pol).where(pol.c.tenant_id == user.tenant_id,
                                           pol.c.severity.in_(body.reset)))
        changed = vm.recompute_sla(conn, user.tenant_id)
        current = vm.sla_policy(conn, user.tenant_id)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.sla_policy_updated", entity_type="vulnerability",
                 detail={"days": {s: current[s]["days"] for s in vm.SEVERITIES},
                         "recomputed": changed})
    return {"policies": [{"severity": s, **current[s]} for s in vm.SEVERITIES], "recomputed": changed}


# ------------------------------------------------------------------ scan allow-list

class TargetIn(StrictModel):
    name: str = Field(min_length=1, max_length=120)
    kind: str
    value: str
    asset_id: str | None = None
    notes: str | None = None
    authorised: bool = False
    exposure: str | None = None         # #95: INTERNET | DMZ | INTERNAL; None = infer from the IP


class TargetPatch(StrictModel):
    name: str | None = Field(None, min_length=1, max_length=120)
    enabled: bool | None = None
    asset_id: str | None = None
    notes: str | None = None
    exposure: str | None = None


def _exposure(value: str | None) -> str | None:
    if value is None or not str(value).strip():
        return None
    e = str(value).strip().upper()
    if e not in vsev.EXPOSURES:
        raise HTTPException(400, f"exposure must be one of {', '.join(vsev.EXPOSURES)}, or empty "
                                 "to infer it from the IP address")
    return e


def _target(conn, tenant_id: str, target_id: str) -> dict:
    vt = t("vuln_scan_targets")
    row = conn.execute(select(vt).where(vt.c.id == target_id, vt.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "scan target not found")
    return dict(row)


@router.get("/targets")
@_safe("list scan targets")
def list_targets(user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    vt, a, u = t("vuln_scan_targets"), t("assets"), t("users")
    return [dict(r) for r in conn.execute(
        select(vt, a.c.name.label("asset_name"), u.c.full_name.label("approved_by_name"))
        .select_from(vt.outerjoin(a, and_(a.c.id == vt.c.asset_id, a.c.tenant_id == vt.c.tenant_id))
                     .outerjoin(u, u.c.id == vt.c.approved_by_user_id))
        .where(vt.c.tenant_id == user.tenant_id).order_by(vt.c.name)).mappings()]


@router.post("/targets", status_code=201)
@_safe("create scan target")
def create_target(body: TargetIn, user: Principal = Depends(require("vulnerabilities", "approve"))):
    if not body.authorised:
        raise HTTPException(400, "confirm that you are authorised to scan this target")
    if not user.user_id:
        raise HTTPException(403, "an approval must be made by a person, not an unlinked API token")
    try:
        value = vapt.normalise_target(body.kind, body.value)
    except vapt.TargetError as e:
        raise HTTPException(400, str(e))
    exposure = _exposure(body.exposure)
    tid, now = str(uuid.uuid4()), now_iso()
    try:
        with engine.begin() as conn:
            _must_exist(conn, "assets", user.tenant_id, body.asset_id, "asset")
            conn.execute(insert(t("vuln_scan_targets")).values(
                id=tid, tenant_id=user.tenant_id, name=body.name.strip(), kind=body.kind.upper(),
                value=value, asset_id=body.asset_id, enabled=True,
                approved_by_user_id=user.user_id, approved_at=now, notes=body.notes,
                exposure=exposure, created_at=now, updated_at=now))
    except IntegrityError:
        raise HTTPException(409, f"{value} is already on the allow-list")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.target_approved", entity_type="vuln_scan_target",
                 entity_id=tid, detail={"kind": body.kind.upper(), "value": value,
                                        "exposure": exposure, "authorised_confirmed": True})
    return {"id": tid, "value": value}


@router.patch("/targets/{target_id}")
@_safe("update scan target")
def update_target(target_id: str, body: TargetPatch,
                  user: Principal = Depends(require("vulnerabilities", "approve"))):
    vals = body.model_dump(exclude_unset=True)
    if not vals:
        raise HTTPException(400, "nothing to update")
    if "enabled" in vals and vals["enabled"] is None:
        raise HTTPException(400, "enabled must be true or false")
    if "name" in vals and not (vals["name"] or "").strip():
        raise HTTPException(400, "name cannot be empty")
    if "exposure" in vals:
        vals["exposure"] = _exposure(vals["exposure"])
    vt = t("vuln_scan_targets")
    with engine.begin() as conn:
        _target(conn, user.tenant_id, target_id)
        _must_exist(conn, "assets", user.tenant_id, vals.get("asset_id"), "asset")
        conn.execute(update(vt).where(vt.c.id == target_id, vt.c.tenant_id == user.tenant_id)
                     .values(**vals))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.target_updated", entity_type="vuln_scan_target",
                 entity_id=target_id, detail=vals)
    return {"ok": True}


@router.delete("/targets/{target_id}")
@_safe("delete scan target")
def delete_target(target_id: str, user: Principal = Depends(require("vulnerabilities", "approve"))):
    vt = t("vuln_scan_targets")
    with engine.begin() as conn:
        row = _target(conn, user.tenant_id, target_id)
        conn.execute(delete(vt).where(vt.c.id == target_id, vt.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.target_removed", entity_type="vuln_scan_target",
                 entity_id=target_id, detail={"value": row["value"]})
    return {"ok": True}


# ------------------------------------------------------------------ custom scope (#93)

class ScopeIn(StrictModel):
    """A CUSTOM selection. Shaped here; checked against the scanner's template index by the
    runner (`_check_scope`), which alone knows which ids, tags and categories exist."""
    tags: list[str] = Field(default_factory=list, max_length=vapt_scope.MAX_GROUPS)
    severities: list[str] = Field(default_factory=list, max_length=len(vapt_scope.SEVERITIES))
    categories: list[str] = Field(default_factory=list, max_length=vapt_scope.MAX_GROUPS)
    template_ids: list[str] = Field(default_factory=list, max_length=vapt_scope.MAX_IDS)


def _runner_token(user: Principal) -> str:
    with engine.connect() as conn:
        try:
            _cid, token = runner.token_for(conn, user.tenant_id)
        except runner.RunnerUnavailable as e:
            raise HTTPException(409, str(e))
    return token


def _check_scope(user: Principal, profile: str, scope: ScopeIn | None) -> tuple[dict | None, dict | None]:
    """(canonical selection, the runner's resolution) for CUSTOM; (None, None) otherwise.
    Call with NO transaction open: it asks the runner."""
    if profile != "CUSTOM":
        if scope is not None:
            raise HTTPException(400, "a template selection is only used by the custom profile")
        return None, None
    if scope is None:
        raise HTTPException(400, "the custom profile needs a template selection")
    try:
        sel = vapt_scope.normalise(scope.model_dump())
    except vapt_scope.ScopeError as e:
        raise HTTPException(400, str(e))
    if not runner.configured():
        raise HTTPException(409, "the bundled scanner is not installed on this server")
    token = _runner_token(user)
    try:
        resolved = runner.resolve_scope(token, sel)
    except runner.ScopeRefused as e:
        raise HTTPException(400, str(e))
    except runner.RunnerUnavailable as e:
        raise HTTPException(502, str(e))
    return sel, resolved


# ------------------------------------------------------------------ schedules

class ScheduleIn(StrictModel):
    name: str = Field(min_length=1, max_length=120)
    profile: str
    frequency: str
    next_run_at: IsoDate = None
    target_ids: list[str] = Field(default_factory=list)
    enabled: bool = True
    scope: ScopeIn | None = None             # [1.6.0 #93] CUSTOM only


class SchedulePatch(StrictModel):
    name: str | None = Field(None, min_length=1, max_length=120)
    frequency: str | None = None
    next_run_at: IsoDate = None
    target_ids: list[str] | None = None
    enabled: bool | None = None
    scope: ScopeIn | None = None             # [1.6.0 #93] CUSTOM schedules only


def _schedule(conn, tenant_id: str, schedule_id: str) -> dict:
    sch = t("vuln_scan_schedules")
    row = conn.execute(select(sch).where(sch.c.id == schedule_id, sch.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "schedule not found")
    return dict(row)


def _set_schedule_targets(conn, tenant_id: str, schedule_id: str, profile: str, ids: list[str]) -> None:
    try:
        targets = vapt.allowed_targets(conn, tenant_id, ids)
        vapt.check_profile_targets(profile, targets)
    except vapt.TargetError as e:
        raise HTTPException(400, str(e))
    st = t("vuln_schedule_targets")
    conn.execute(delete(st).where(st.c.schedule_id == schedule_id, st.c.tenant_id == tenant_id))
    for x in targets:
        conn.execute(insert(st).values(tenant_id=tenant_id, schedule_id=schedule_id, target_id=x["id"]))


def _create_schedule(conn, user: Principal, *, name, profile, frequency, next_run_at, target_ids,
                     enabled=True, scope: dict | None = None) -> str:
    if frequency not in vapt.FREQUENCIES:
        raise HTTPException(400, f"frequency must be one of {', '.join(vapt.FREQUENCIES)}")
    if profile not in vapt.PROFILES:
        raise HTTPException(400, f"profile must be one of {', '.join(vapt.PROFILES)}")
    if (profile == "CUSTOM") != (scope is not None):
        raise HTTPException(400, "a template selection goes with the custom profile, and only it")
    sid = str(uuid.uuid4())
    conn.execute(insert(t("vuln_scan_schedules")).values(
        id=sid, tenant_id=user.tenant_id, name=name.strip(), profile=profile, frequency=frequency,
        next_run_at=next_run_at or vapt.next_run(now_iso(), frequency), enabled=enabled,
        created_by_user_id=user.user_id, **({"scope": scope} if scope is not None else {})))
    _set_schedule_targets(conn, user.tenant_id, sid, profile, target_ids)
    return sid


@router.get("/schedules")
@_safe("list scan schedules")
def list_schedules(user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    sch, st = t("vuln_scan_schedules"), t("vuln_schedule_targets")
    out = []
    for r in conn.execute(select(sch).where(sch.c.tenant_id == user.tenant_id)
                          .order_by(sch.c.next_run_at)).mappings():
        ids = list(conn.execute(select(st.c.target_id).where(
            st.c.schedule_id == r["id"], st.c.tenant_id == user.tenant_id)).scalars())
        out.append({**dict(r), "target_ids": ids})
    return out


@router.post("/schedules", status_code=201)
@_safe("create scan schedule")
def create_schedule(body: ScheduleIn, user: Principal = Depends(require("vulnerabilities", "approve"))):
    if body.profile not in vapt.PROFILES:
        raise HTTPException(400, f"profile must be one of {', '.join(vapt.PROFILES)}")
    sel, _resolved = _check_scope(user, body.profile, body.scope)
    with engine.begin() as conn:
        sid = _create_schedule(conn, user, name=body.name, profile=body.profile,
                               frequency=body.frequency, next_run_at=body.next_run_at,
                               target_ids=body.target_ids, enabled=body.enabled, scope=sel)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.schedule_created", entity_type="vuln_scan_schedule",
                 entity_id=sid, detail={"profile": body.profile, "frequency": body.frequency,
                                        "targets": len(body.target_ids),
                                        **({"scope": vapt_scope.summary(sel)} if sel else {})})
    return {"id": sid}


@router.patch("/schedules/{schedule_id}")
@_safe("update scan schedule")
def update_schedule(schedule_id: str, body: SchedulePatch,
                    user: Principal = Depends(require("vulnerabilities", "approve"))):
    vals = body.model_dump(exclude_unset=True)
    if not vals:
        raise HTTPException(400, "nothing to update")
    sch = t("vuln_scan_schedules")
    if "scope" in vals:                                              # [1.6.0 #93]
        with engine.connect() as conn:
            profile = _schedule(conn, user.tenant_id, schedule_id)["profile"]
        if profile != "CUSTOM" or body.scope is None:
            raise HTTPException(400, "only a custom schedule has a template selection, and it "
                                     "cannot be removed")
        vals["scope"], _resolved = _check_scope(user, profile, body.scope)
    with engine.begin() as conn:
        row = _schedule(conn, user.tenant_id, schedule_id)
        ids = vals.pop("target_ids", None)
        if "frequency" in vals and vals["frequency"] not in vapt.FREQUENCIES:
            raise HTTPException(400, f"frequency must be one of {', '.join(vapt.FREQUENCIES)}")
        for k in ("enabled", "next_run_at", "name", "frequency"):
            if k in vals and vals[k] is None:
                raise HTTPException(400, f"{k} cannot be empty")
        if vals:
            conn.execute(update(sch).where(sch.c.id == schedule_id, sch.c.tenant_id == user.tenant_id)
                         .values(**vals))
        if ids is not None:
            _set_schedule_targets(conn, user.tenant_id, schedule_id, row["profile"], ids)
    if "scope" in vals:
        vals["scope"] = vapt_scope.summary(vals["scope"])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.schedule_updated", entity_type="vuln_scan_schedule",
                 entity_id=schedule_id, detail={**vals, **({"targets": len(ids)} if ids is not None else {})})
    return {"ok": True}


@router.delete("/schedules/{schedule_id}")
@_safe("delete scan schedule")
def delete_schedule(schedule_id: str, user: Principal = Depends(require("vulnerabilities", "approve"))):
    sch = t("vuln_scan_schedules")
    with engine.begin() as conn:
        _schedule(conn, user.tenant_id, schedule_id)
        conn.execute(delete(sch).where(sch.c.id == schedule_id, sch.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.schedule_deleted", entity_type="vuln_scan_schedule",
                 entity_id=schedule_id)
    return {"ok": True}


# ------------------------------------------------------------------ bundled VAPT

@router.get("/vapt/status")
@_safe("vapt status")
def vapt_status(user: Principal = Depends(require("vulnerabilities", "view"))):
    out = {"installed": runner.configured(), "enabled": False, "connector_id": None,
           "connector_status": None, "health": None, "health_error": None,
           "profiles": [{"key": k, "description": d} for k, d in vapt.PROFILES.items()]}
    if not out["installed"]:
        return out
    with engine.connect() as conn:
        row = runner.connector_row(conn, user.tenant_id)
        if row is None:
            return out
        out.update(connector_id=row["id"], connector_status=row["status"])
        try:
            _cid, token = runner.token_for(conn, user.tenant_id)
        except runner.RunnerUnavailable as e:
            out["health_error"] = str(e)
            return out
    out["enabled"] = True
    try:
        out["health"] = runner.health(token)                  # outside the connection
    except runner.RunnerUnavailable as e:
        out["health_error"] = str(e)
    return out


def _templates_answer(user: Principal, key: tuple, call):
    """A runner catalogue call, through the shared cache. Only for organisations with bundled
    scanning enabled, even when the answer is already cached."""
    if not runner.configured():
        raise HTTPException(409, "the bundled scanner is not installed on this server")
    token = _runner_token(user)
    try:
        return vapt_scope.cached(key, lambda: call(token))
    except runner.ScopeRefused as e:
        raise HTTPException(400, str(e))
    except runner.RunnerUnavailable as e:
        raise HTTPException(502, str(e))


@router.get("/vapt/templates")
@_safe("vapt templates")
def vapt_templates(q: str | None = Query(None, max_length=100),
                   tags: str | None = Query(None, max_length=2000),
                   severity: str | None = Query(None, max_length=100),
                   category: str | None = Query(None, max_length=2000),
                   ids: str | None = Query(None, max_length=8000),
                   offset: int = Query(0, ge=0, le=100000), limit: int = Query(50, ge=1, le=200),
                   user: Principal = Depends(require("vulnerabilities", "view"))):
    """The templates a CUSTOM scan may select (never code, headless or unsafe-tagged ones),
    searched and paged by the runner from its built-in index."""
    params = {k: v for k, v in (("q", q), ("tags", tags), ("severity", severity),
                                ("category", category), ("ids", ids)) if v}
    params.update(offset=offset, limit=limit)
    return _templates_answer(user, ("list", tuple(sorted(params.items()))),
                             lambda token: runner.templates(token, params))


@router.get("/vapt/templates/facets")
@_safe("vapt template facets")
def vapt_template_facets(user: Principal = Depends(require("vulnerabilities", "view"))):
    return _templates_answer(user, ("facets",), runner.template_facets)


@router.post("/vapt/templates/resolve")
@_safe("vapt resolve scope")
def vapt_resolve_scope(body: ScopeIn, user: Principal = Depends(require("vulnerabilities", "view"))):
    """How many templates a selection runs (the picker's count), or 400 naming what the
    scanner refuses. Nothing is stored."""
    sel, resolved = _check_scope(user, "CUSTOM", body)
    return {"selection": sel, "resolved": resolved.get("resolved"),
            "network": bool(resolved.get("network")), "index_version": resolved.get("index_version")}


@router.post("/vapt/enable", status_code=201)
@_safe("enable vapt")
def vapt_enable(user: Principal = Depends(require("vulnerabilities", "approve"))):
    _also(user, "connectors", "add")
    if not runner.configured():
        raise HTTPException(409, "the bundled scanner is not installed on this server: start the "
                                 "`vapt` compose profile and set VAPT_RUNNER_URL (see _docker/VAPT.md)")
    if crypto.key_problem():
        raise HTTPException(409, "INTEGRATIONS_SECRET_KEY is not set, so the scanner token cannot "
                                 "be stored")
    with engine.connect() as conn:
        existing = runner.connector_row(conn, user.tenant_id)
    if existing and existing["status"] in ("ACTIVE", "ERROR") and existing["credentials_ciphertext"]:
        raise HTTPException(409, "bundled scanning is already enabled for this organisation")
    try:
        token = runner.pair(label=user.tenant_id)            # no transaction open
    except runner.RunnerUnavailable as e:
        raise HTTPException(502, str(e))
    c = t("connectors")
    if existing is None:
        # A disconnected connection keeps its row (and its name is unique per type), so
        # re-enabling revives it instead of inserting a twin.
        with engine.connect() as conn:
            existing = conn.execute(select(c).where(
                c.c.tenant_id == user.tenant_id, c.c.connector_type == runner.CONNECTOR_TYPE,
                c.c.name == VAPT_CONNECTOR_NAME)).mappings().first()
    cid = existing["id"] if existing else str(uuid.uuid4())
    ciphertext, key_id = crypto.encrypt(user.tenant_id, cid, {"runner_token": token})
    hint = crypto.hint({"runner_token": token}, ["runner_token"])
    with engine.begin() as conn:
        values = dict(credentials_ciphertext=ciphertext, credentials_key_id=key_id,
                      credentials_hint=hint, status="ACTIVE", base_url=settings.vapt_runner_url,
                      last_error=None, consecutive_failures=0, disconnected_at=None)
        if existing:
            conn.execute(update(c).where(c.c.id == cid, c.c.tenant_id == user.tenant_id).values(**values))
        else:
            conn.execute(insert(c).values(
                id=cid, tenant_id=user.tenant_id, connector_type=runner.CONNECTOR_TYPE,
                name=VAPT_CONNECTOR_NAME, mode="BUNDLED", config={}, auto_sync=True,
                sync_interval_minutes=1440, created_by_user_id=user.user_id, **values))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.vapt_enabled", entity_type="connector", entity_id=cid)
    return {"connector_id": cid, "enabled": True}


# ------------------------------------------------------------------ scans

class ScanIn(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    profile: str
    target_ids: list[str]
    run_now: bool = True
    frequency: str | None = None             # set to also (or only) schedule it
    next_run_at: IsoDate = None
    scope: ScopeIn | None = None             # [1.6.0 #93] CUSTOM only


def _scan_row(conn, tenant_id: str, scan_id: str) -> dict:
    s = t("vuln_scans")
    row = conn.execute(select(s).where(s.c.id == scan_id, s.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "scan not found")
    return dict(row)


def _scans_stmt(tenant_id: str):
    s, u = t("vuln_scans"), t("users")
    return (select(s, u.c.full_name.label("created_by_name"))
            .select_from(s.outerjoin(u, u.c.id == s.c.created_by_user_id))
            .where(s.c.tenant_id == tenant_id))


@router.get("/scans")
@_safe("list scans")
def list_scans(source: str | None = Query(None), status: str | None = Query(None),
               kind: str | None = Query(None, pattern="^(bundled|import|connector)$"),
               limit: int = Query(200, ge=1, le=1000),
               user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    s = t("vuln_scans")
    stmt = _scans_stmt(user.tenant_id)
    if source:
        stmt = stmt.where(s.c.source == source.upper())
    if status:
        stmt = stmt.where(s.c.status == status.upper())
    if kind == "bundled":
        stmt = stmt.where(s.c.source == "BUNDLED_VAPT")
    elif kind == "import":
        stmt = stmt.where(s.c.source.like("IMPORT\\_%"))
    elif kind == "connector":
        stmt = stmt.where(s.c.source.in_(("NESSUS_API", "OPENVAS_API", "FLEET")))
    return [dict(r) for r in conn.execute(
        stmt.order_by(s.c.created_at.desc()).limit(limit)).mappings()]


@router.post("/scans", status_code=201)
@_safe("start scan")
def start_scan(body: ScanIn, background: BackgroundTasks,
               user: Principal = Depends(require("vulnerabilities", "approve"))):
    if body.profile not in vapt.PROFILES:
        raise HTTPException(400, f"profile must be one of {', '.join(vapt.PROFILES)}")
    if not body.run_now and not body.frequency:
        raise HTTPException(400, "choose Run now, a schedule, or both")
    if not runner.configured():
        raise HTTPException(409, "the bundled scanner is not installed on this server")
    sel, resolved = _check_scope(user, body.profile, body.scope)       # before the transaction
    scan_id = schedule_id = None
    with engine.begin() as conn:
        try:
            targets = vapt.allowed_targets(conn, user.tenant_id, body.target_ids)
            vapt.check_profile_targets(body.profile, targets)
        except vapt.TargetError as e:
            raise HTTPException(400, str(e))
        try:
            runner.token_for(conn, user.tenant_id)
        except runner.RunnerUnavailable as e:
            raise HTTPException(409, str(e))
        if body.run_now:
            scan_id = vapt.queue_scan(conn, tenant_id=user.tenant_id, name=body.name.strip(),
                                      profile=body.profile, targets=targets, user_id=user.user_id,
                                      scope=sel)
        if body.frequency:
            schedule_id = _create_schedule(conn, user, name=body.name, profile=body.profile,
                                           frequency=body.frequency, next_run_at=body.next_run_at,
                                           target_ids=body.target_ids, scope=sel)
    if scan_id:
        background.add_task(vapt.submit, user.tenant_id, scan_id)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.scan_started" if scan_id else "vulnerability.schedule_created",
                 entity_type="vuln_scan" if scan_id else "vuln_scan_schedule",
                 entity_id=scan_id or schedule_id,
                 detail={"profile": body.profile, "targets": [x["value"] for x in targets],
                         "schedule_id": schedule_id,
                         **({"scope": vapt_scope.summary(sel)} if sel else {})})
    return {"scan_id": scan_id, "schedule_id": schedule_id, "status": "QUEUED" if scan_id else None,
            **({"resolved": resolved.get("resolved")} if resolved else {})}


@router.get("/scans/{scan_id}")
@_safe("scan detail")
def scan_detail(scan_id: str, user: Principal = Depends(require("vulnerabilities", "view")),
                conn=Depends(get_conn)):
    s = t("vuln_scans")
    row = conn.execute(_scans_stmt(user.tenant_id).where(s.c.id == scan_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "scan not found")
    sc, vt = t("vuln_scan_scope"), t("vuln_scan_targets")
    targets = [dict(r) for r in conn.execute(
        select(vt.c.id, vt.c.name, vt.c.kind, vt.c.value)
        .join(sc, and_(sc.c.target_id == vt.c.id, sc.c.tenant_id == vt.c.tenant_id))
        .where(sc.c.scan_id == scan_id, sc.c.tenant_id == user.tenant_id)).mappings()]
    ev = None
    if row["report_evidence_id"]:
        e = t("evidence")
        ev = conn.execute(select(e.c.id, e.c.title, e.c.file_id).where(
            e.c.id == row["report_evidence_id"], e.c.tenant_id == user.tenant_id)).mappings().first()
    occ = t("vulnerability_occurrences")
    findings = conn.execute(select(func.count()).where(occ.c.scan_id == scan_id,
                                                       occ.c.tenant_id == user.tenant_id)).scalar()
    return {**dict(row), "targets": targets, "report_evidence": dict(ev) if ev else None,
            "findings": findings}


@router.post("/scans/{scan_id}/cancel")
@_safe("cancel scan")
def cancel_scan(scan_id: str, user: Principal = Depends(require("vulnerabilities", "approve"))):
    with engine.connect() as conn:
        _scan_row(conn, user.tenant_id, scan_id)
    try:
        status = vapt.cancel(user.tenant_id, scan_id, user.user_id)
    except LookupError:
        raise HTTPException(404, "scan not found")
    except vapt.TargetError as e:
        raise HTTPException(409, str(e))
    return {"status": status}


@router.get("/scans/{scan_id}/report.pdf")
@_safe("scan report pdf")
def scan_report(scan_id: str, user: Principal = Depends(require("vulnerabilities", "view")),
                conn=Depends(get_conn)):
    scan = _scan_row(conn, user.tenant_id, scan_id)
    pdf = reports.scan_report_pdf(conn, user.tenant_id, scan)
    return Response(content=pdf, media_type="application/pdf", headers={
        "Content-Disposition": attachment(f"vulnerability-scan-{scan['scan_date'][:10]}-{scan_id[:8]}.pdf")})


@router.delete("/scans/{scan_id}")
@_safe("delete scan")
def delete_scan(scan_id: str, user: Principal = Depends(require("vulnerabilities", "delete"))):
    s = t("vuln_scans")
    with engine.begin() as conn:
        scan = _scan_row(conn, user.tenant_id, scan_id)
        if scan["status"] in ("QUEUED", "RUNNING"):
            raise HTTPException(409, "cancel the scan before deleting it")
        conn.execute(delete(s).where(s.c.id == scan_id, s.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.scan_deleted", entity_type="vuln_scan", entity_id=scan_id,
                 detail={"name": scan["name"], "source": scan["source"]})
    return {"ok": True}


# ------------------------------------------------------------------ report imports

@router.get("/imports")
@_safe("list imports")
def list_imports(user: Principal = Depends(require("vulnerabilities", "view")), conn=Depends(get_conn)):
    s = t("vuln_scans")
    return [dict(r) for r in conn.execute(
        _scans_stmt(user.tenant_id).where(s.c.source.like("IMPORT\\_%"))
        .order_by(s.c.created_at.desc()).limit(500)).mappings()]


@router.get("/imports/formats")
def import_formats(user: Principal = Depends(require("vulnerabilities", "view"))):
    from api.domain.vuln_parsers import FORMATS
    return [{"key": k, "label": v[3], "source": v[1]} for k, v in FORMATS.items()]


@router.post("/imports", status_code=201)
@_safe("import scan report")
async def import_report(file: UploadFile = File(...), format: str = Form("auto"),
                        name: str | None = Form(None), scan_date: str | None = Form(None),
                        include_info: bool = Form(True),
                        user: Principal = Depends(require("vulnerabilities", "add"))):
    from api.domain.vuln_parsers import FORMATS, ParseError, parse
    try:
        scan_date = iso_or_none(scan_date)
    except ValueError as e:
        raise HTTPException(400, f"scan_date: {e}")
    data = await file.read(MAX_IMPORT_BYTES + 1)
    if len(data) > MAX_IMPORT_BYTES:
        raise HTTPException(413, "the report exceeds the 25 MB upload limit — compress it "
                                 "(.gz or .zip) or split it")
    if not data:
        raise HTTPException(400, "the file is empty")
    fmt = (format or "auto").strip().lower()
    if fmt != "auto" and fmt not in FORMATS:
        raise HTTPException(400, f"format must be auto or one of {', '.join(FORMATS)}")
    sha = hashlib.sha256(data).hexdigest()
    s = t("vuln_scans")
    with engine.connect() as conn:
        dup = conn.execute(select(s.c.id, s.c.counts).where(
            s.c.tenant_id == user.tenant_id, s.c.external_scan_id == sha,
            s.c.source.like("IMPORT\\_%"))).mappings().first()
    if dup:
        # 200 rather than 201: nothing was created, the earlier import is the answer.
        return JSONResponse({"scan_id": dup["id"], "duplicate": True, "counts": dup["counts"]})
    filename = file.filename or "report"
    try:
        fmt, parsed = parse(fmt, data, filename=filename, include_info=include_info)
    except ParseError as e:
        raise HTTPException(400, f"could not import {filename}: {e}")
    _parser, source, rule_source, label = FORMATS[fmt]
    saved: list[str] = []
    try:
        with engine.begin() as conn:
            member_id = _member_id(conn, user)
            scan_id = vm.create_scan(
                conn, tenant_id=user.tenant_id, name=(name or "").strip() or f"{label} · {filename}",
                source=source, scan_date=scan_date, status="RUNNING", external_scan_id=sha,
                scope_key=f"import:{rule_source}", covered_hosts=sorted(parsed.scanned_hosts),
                created_by_user_id=user.user_id,
                tool_versions={"tool": parsed.tool, "format": fmt, "file": filename,
                               **{k: v for k, v in parsed.meta.items() if v}})
            ev_id, file_id = vm.store_report_evidence(
                conn, tenant_id=user.tenant_id, data=data, filename=filename,
                mime_type=file.content_type, title=f"Scan report ({label}) · {filename}",
                source_type="REPORT_IMPORT", connector_type=fmt, source_label=label,
                source_ref=filename, member_id=member_id, saved_keys=saved)
            res = vm.ingest(conn, tenant_id=user.tenant_id, scan_id=scan_id, items=parsed.items)
            conn.execute(update(s).where(s.c.id == scan_id, s.c.tenant_id == user.tenant_id).values(
                status="COMPLETED", progress_pct=100, finished_at=now_iso(),
                report_evidence_id=ev_id, source_file_id=file_id))
            webhooks.emit(conn, tenant_id=user.tenant_id, event_type="vulnerability.scan_completed",
                          data={"scan_id": scan_id, "source": source, "file": filename,
                                "counts": res.counts()})
    except IntegrityError:
        for k in saved:
            storage.delete(k)
        raise HTTPException(409, "this report is being imported by another request")
    except Exception:
        for k in saved:
            storage.delete(k)
        raise
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.report_imported", entity_type="vuln_scan", entity_id=scan_id,
                 detail={"format": fmt, "file": filename, "sha256": sha, **res.counts()})
    return {"scan_id": scan_id, "duplicate": False, "format": fmt, "evidence_id": ev_id,
            "counts": res.counts()}


# ------------------------------------------------------------------ bulk

class BulkAssign(StrictModel):
    ids: list[str] = Field(min_length=1, max_length=1000)
    owner_person_id: str | None = None


@router.post("/bulk-assign")
@_safe("bulk assign vulnerabilities")
def bulk_assign(body: BulkAssign, user: Principal = Depends(require("vulnerabilities", "edit"))):
    v = t("vulnerabilities")
    with engine.begin() as conn:
        _must_exist(conn, "people", user.tenant_id, body.owner_person_id, "owner")
        n = conn.execute(update(v).where(v.c.tenant_id == user.tenant_id, v.c.id.in_(body.ids))
                         .values(owner_person_id=body.owner_person_id)).rowcount
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.owner_assigned", entity_type="vulnerability",
                 detail={"count": n, "owner_person_id": body.owner_person_id})
    return {"updated": n}


# ------------------------------------------------------------------ severity rules (#95)

class RuleConditions(StrictModel):
    """Every non-empty condition must hold; within one list any value will do, except
    `with_rule_ids_on_same_host`, which needs all of them on the same host (a rule id such as
    `ssh-password-auth`, or `port:22` for any finding on that port)."""
    ports: list[int] = Field(default_factory=list, max_length=200)
    template_ids: list[str] = Field(default_factory=list, max_length=200)
    tags_any: list[str] = Field(default_factory=list, max_length=100)
    exposure_in: list[str] = Field(default_factory=list, max_length=3)
    asset_criticality_in: list[str] = Field(default_factory=list, max_length=4)
    scanner_severity_in: list[str] = Field(default_factory=list, max_length=5)
    with_rule_ids_on_same_host: list[str] = Field(default_factory=list, max_length=20)


class RuleIn(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(None, max_length=2000)
    enabled: bool = True
    priority: int = Field(100, ge=0, le=10000)
    conditions: RuleConditions
    action: str
    target_severity: str


class RulePatch(StrictModel):
    name: str | None = Field(None, min_length=1, max_length=200)
    description: str | None = Field(None, max_length=2000)
    enabled: bool | None = None
    priority: int | None = Field(None, ge=0, le=10000)
    conditions: RuleConditions | None = None
    action: str | None = None
    target_severity: str | None = None


class PreviewIn(StrictModel):
    """No rule: what "Re-grade" would do with the stored rules. A rule (with `rule_id` when it
    edits an existing one): what the rules would do with that draft in place."""
    rule: RuleIn | None = None
    rule_id: str | None = None


#: What a built-in allows: switch it off or move it in the order. Its logic is the shipped
#: default; to grade differently, add a custom rule (or duplicate the built-in and disable it).
BUILTIN_EDITABLE = {"enabled", "priority"}


def _words(values: list[str], allowed: tuple[str, ...], what: str) -> list[str]:
    out = sorted({str(x).strip().upper() for x in values if str(x).strip()},
                 key=lambda x: allowed.index(x) if x in allowed else 99)
    bad = [x for x in out if x not in allowed]
    if bad:
        raise HTTPException(400, f"{what} must be among {', '.join(allowed)}")
    return out


def _ids(values: list[str], what: str) -> list[str]:
    out = sorted({str(x).strip().lower() for x in values if str(x).strip()})
    if any(len(x) > 200 for x in out):
        raise HTTPException(400, f"{what}: each value is at most 200 characters")
    return out


def _conditions(c: RuleConditions) -> dict:
    if any(not 0 <= p <= 65535 for p in c.ports):
        raise HTTPException(400, "ports must be between 0 and 65535")
    out = {"ports": sorted(set(c.ports)),
           "template_ids": _ids(c.template_ids, "template ids"),
           "tags_any": _ids(c.tags_any, "tags"),
           "exposure_in": _words(c.exposure_in, vsev.EXPOSURES, "exposure"),
           "asset_criticality_in": _words(c.asset_criticality_in, vsev.CRITICALITIES,
                                          "asset criticality"),
           "scanner_severity_in": _words(c.scanner_severity_in, vm.SEVERITIES, "scanner severity"),
           "with_rule_ids_on_same_host": _ids(c.with_rule_ids_on_same_host, "correlated rule ids")}
    out = {k: v_ for k, v_ in out.items() if v_}
    if not out:
        raise HTTPException(400, "a rule needs at least one condition (port, template id, tag, "
                                 "exposure, asset criticality, scanner severity or a correlated "
                                 "finding): an empty rule would regrade everything")
    return out


def _action(action: str, target: str) -> tuple[str, str]:
    a, tg = (action or "").strip().upper(), (target or "").strip().upper()
    if a not in vsev.ACTIONS:
        raise HTTPException(400, f"action must be one of {', '.join(vsev.ACTIONS)}")
    if tg not in vm.SEVERITIES:
        raise HTTPException(400, f"target_severity must be one of {', '.join(vm.SEVERITIES)}")
    return a, tg


def _rule(conn, tenant_id: str, rule_id: str) -> dict:
    r = t("vuln_severity_rules")
    row = conn.execute(select(r).where(r.c.id == rule_id, r.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "severity rule not found")
    return dict(row)


def _rule_out(row: dict, counts: dict[str, int]) -> dict:
    keep = ("id", "name", "description", "enabled", "priority", "conditions", "action",
            "target_severity", "is_builtin", "builtin_key", "created_at", "updated_at")
    return {**{k: row[k] for k in keep}, "applied_to_open": counts.get(row["id"], 0)}


def _list_rules(conn, tenant_id: str) -> list[dict]:
    vsev.ensure_builtins(conn, tenant_id)
    r, v = t("vuln_severity_rules"), t("vulnerabilities")
    counts = dict(conn.execute(select(v.c.severity_rule_id, func.count()).where(
        v.c.tenant_id == tenant_id, v.c.status.in_(vm.OPEN_STATUSES),
        v.c.severity_rule_id.isnot(None)).group_by(v.c.severity_rule_id)).all())
    rows = conn.execute(select(r).where(r.c.tenant_id == tenant_id)
                        .order_by(r.c.priority, r.c.created_at, r.c.id)).mappings().all()
    return [_rule_out(dict(x), counts) for x in rows]


def _rule_audit(row: dict) -> dict:
    return {k: row[k] for k in ("name", "enabled", "priority", "conditions", "action",
                                "target_severity")}


@router.get("/severity-rules")
@_safe("list severity rules")
def list_severity_rules(user: Principal = Depends(require("vulnerabilities", "view"))):
    # engine.begin(), not get_conn: the first read seeds the built-ins for this organisation.
    with engine.begin() as conn:
        return {"rules": _list_rules(conn, user.tenant_id),
                "defaults": {"sensitive_ports": vsev.SENSITIVE_PORTS,
                             "high_risk_ports": vsev.HIGH_RISK_PORTS}}


@router.post("/severity-rules", status_code=201)
@_safe("create severity rule")
def create_severity_rule(body: RuleIn, user: Principal = Depends(require("vulnerabilities", "approve"))):
    cond = _conditions(body.conditions)
    action, target = _action(body.action, body.target_severity)
    rid, now = str(uuid.uuid4()), now_iso()
    row = {"name": body.name.strip(), "description": (body.description or "").strip() or None,
           "enabled": body.enabled, "priority": body.priority, "conditions": cond,
           "action": action, "target_severity": target}
    if not row["name"]:
        raise HTTPException(400, "name cannot be empty")
    with engine.begin() as conn:
        vsev.ensure_builtins(conn, user.tenant_id)
        conn.execute(insert(t("vuln_severity_rules")).values(
            id=rid, tenant_id=user.tenant_id, **row, is_builtin=False, builtin_key=None,
            created_by_user_id=user.user_id, updated_by_user_id=user.user_id,
            created_at=now, updated_at=now))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.severity_rule_created", entity_type="vuln_severity_rule",
                 entity_id=rid, detail={"after": _rule_audit(row)})
    return {"id": rid}


@router.post("/severity-rules/preview")
@_safe("preview severity rules")
def preview_severity_rules(body: PreviewIn | None = None,
                           user: Principal = Depends(require("vulnerabilities", "view"))):
    body = body or PreviewIn()
    with engine.begin() as conn:
        stored = vsev.load_rules(conn, user.tenant_id)
        if body.rule_id:
            _rule(conn, user.tenant_id, body.rule_id)
        out = vsev.regrade(conn, user.tenant_id, apply=False, rules=stored)
        if body.rule is None:
            return {**out, "draft": False}
        action, target = _action(body.rule.action, body.rule.target_severity)
        draft = vsev.Rule(id=body.rule_id or "draft", name=body.rule.name.strip() or "Draft rule",
                          priority=body.rule.priority, conditions=_conditions(body.rule.conditions),
                          action=action, target_severity=target, enabled=body.rule.enabled,
                          created_at="~")
        rules = [r for r in stored if r.id != body.rule_id] + [draft]
        with_draft = vsev.regrade(conn, user.tenant_id, apply=False, rules=rules)
        return {**with_draft, "draft": True, "changed_without_draft": out["changed"]}


@router.patch("/severity-rules/{rule_id}")
@_safe("update severity rule")
def update_severity_rule(rule_id: str, body: RulePatch,
                         user: Principal = Depends(require("vulnerabilities", "approve"))):
    sent = body.model_dump(exclude_unset=True)
    if not sent:
        raise HTTPException(400, "nothing to update")
    r = t("vuln_severity_rules")
    with engine.begin() as conn:
        row = _rule(conn, user.tenant_id, rule_id)
        if row["is_builtin"] and set(sent) - BUILTIN_EDITABLE:
            raise HTTPException(400, "a built-in rule can only be enabled, disabled or moved in "
                                     "the order; add a custom rule to grade differently")
        values: dict = {}
        if "name" in sent:
            if not (sent["name"] or "").strip():
                raise HTTPException(400, "name cannot be empty")
            values["name"] = sent["name"].strip()
        if "description" in sent:
            values["description"] = (sent["description"] or "").strip() or None
        for k in ("enabled", "priority"):
            if k in sent:
                if sent[k] is None:
                    raise HTTPException(400, f"{k} cannot be empty")
                values[k] = sent[k]
        if "conditions" in sent:
            if body.conditions is None:
                raise HTTPException(400, "conditions cannot be empty")
            values["conditions"] = _conditions(body.conditions)
        if "action" in sent or "target_severity" in sent:
            values["action"], values["target_severity"] = _action(
                sent.get("action") or row["action"], sent.get("target_severity") or row["target_severity"])
        values.update(updated_by_user_id=user.user_id, updated_at=now_iso())
        conn.execute(update(r).where(r.c.id == rule_id, r.c.tenant_id == user.tenant_id).values(**values))
        after = _rule(conn, user.tenant_id, rule_id)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.severity_rule_updated", entity_type="vuln_severity_rule",
                 entity_id=rule_id, detail={"before": _rule_audit(row), "after": _rule_audit(after),
                                            "builtin": row["is_builtin"]})
    return {"ok": True}


@router.delete("/severity-rules/{rule_id}")
@_safe("delete severity rule")
def delete_severity_rule(rule_id: str, user: Principal = Depends(require("vulnerabilities", "approve"))):
    r = t("vuln_severity_rules")
    with engine.begin() as conn:
        row = _rule(conn, user.tenant_id, rule_id)
        if row["is_builtin"]:
            raise HTTPException(409, "a built-in rule cannot be deleted; disable it instead")
        conn.execute(delete(r).where(r.c.id == rule_id, r.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.severity_rule_deleted", entity_type="vuln_severity_rule",
                 entity_id=rule_id, detail={"before": _rule_audit(row)})
    return {"ok": True}


@router.post("/regrade")
@_safe("regrade vulnerabilities")
def regrade_vulnerabilities(user: Principal = Depends(require("vulnerabilities", "approve"))):
    """Apply the current rules to every open finding now (manual grades are kept). The only way
    a rule change reaches findings a scan has not seen again."""
    with engine.begin() as conn:
        out = vsev.regrade(conn, user.tenant_id, apply=True)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.regraded", entity_type="vulnerability",
                 detail={"open": out["open"], "changed": out["changed"],
                         "reasons_changed": out["reasons_changed"],
                         "manual_kept": out["manual_kept"], "transitions": out["transitions"]})
    return out


# ------------------------------------------------------------------ one vulnerability

@router.get("/{vuln_id}")
@_safe("vulnerability detail")
def vulnerability_detail(vuln_id: str, user: Principal = Depends(require("vulnerabilities", "view")),
                         conn=Depends(get_conn)):
    tid = user.tenant_id
    v = t("vulnerabilities")
    row = conn.execute(_list_stmt(tid).where(v.c.id == vuln_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "vulnerability not found")
    out = _decorate(dict(row), _today())
    occ, s = t("vulnerability_occurrences"), t("vuln_scans")
    out["occurrences"] = [
        {**dict(r), "cvss_score": None if r["cvss_score"] is None else float(r["cvss_score"])}
        for r in conn.execute(
            select(occ.c.scan_id, occ.c.seen_at, occ.c.severity, occ.c.cvss_score, occ.c.raw_excerpt,
                   occ.c.adjusted_severity, occ.c.severity_reason,
                   s.c.name.label("scan_name"), s.c.source.label("scan_source"))
            .join(s, and_(s.c.id == occ.c.scan_id, s.c.tenant_id == occ.c.tenant_id))
            .where(occ.c.vulnerability_id == vuln_id, occ.c.tenant_id == tid)
            .order_by(occ.c.seen_at.desc())).mappings()]
    ih = t("integration_hosts")
    out["integration_host"] = None
    if row["integration_host_id"]:
        h = conn.execute(select(ih.c.id, ih.c.hostname, ih.c.source_type, ih.c.status).where(
            ih.c.id == row["integration_host_id"], ih.c.tenant_id == tid)).mappings().first()
        out["integration_host"] = dict(h) if h else None
    c, vc = t("controls"), t("vulnerability_controls")
    out["controls"] = [dict(r) for r in conn.execute(
        select(c.c.id, c.c.code, c.c.statement).join(vc, and_(vc.c.control_id == c.c.id, vc.c.tenant_id == c.c.tenant_id))
        .where(vc.c.vulnerability_id == vuln_id, vc.c.tenant_id == tid).order_by(c.c.code)).mappings()]
    f, vf = t("findings"), t("vulnerability_findings")
    out["findings"] = [dict(r) for r in conn.execute(
        select(f.c.id, f.c.reference, f.c.title, f.c.status, f.c.due_at)
        .join(vf, and_(vf.c.finding_id == f.c.id, vf.c.tenant_id == f.c.tenant_id))
        .where(vf.c.vulnerability_id == vuln_id, vf.c.tenant_id == tid)).mappings()]
    rk, vr = t("risks"), t("vulnerability_risks")
    out["risks"] = [dict(r) for r in conn.execute(
        select(rk.c.id, rk.c.reference, rk.c.title, rk.c.status, rk.c.inherent_score)
        .join(vr, and_(vr.c.risk_id == rk.c.id, vr.c.tenant_id == rk.c.tenant_id))
        .where(vr.c.vulnerability_id == vuln_id, vr.c.tenant_id == tid)).mappings()]
    tk, vt_ = t("tasks"), t("vulnerability_tasks")
    out["tasks"] = [dict(r) for r in conn.execute(
        select(tk.c.id, tk.c.title, tk.c.status, tk.c.next_due_at)
        .join(vt_, and_(vt_.c.task_id == tk.c.id, vt_.c.tenant_id == tk.c.tenant_id))
        .where(vt_.c.vulnerability_id == vuln_id, vt_.c.tenant_id == tid)).mappings()]
    e, ve, fl = t("evidence"), t("vulnerability_evidence"), t("files")
    out["evidence"] = [dict(r) for r in conn.execute(
        select(e.c.id, e.c.title, e.c.issued_at, e.c.file_id, ve.c.kind, ve.c.created_at,
               fl.c.mime_type, fl.c.original_name)
        .join(ve, and_(ve.c.evidence_id == e.c.id, ve.c.tenant_id == e.c.tenant_id))
        .outerjoin(fl, and_(fl.c.id == e.c.file_id, fl.c.tenant_id == e.c.tenant_id))
        .where(ve.c.vulnerability_id == vuln_id, ve.c.tenant_id == tid)
        .order_by(ve.c.created_at.desc())).mappings()]
    out["has_retest_evidence"] = any(x["kind"] == "RETEST" for x in out["evidence"])
    return out


class VulnPatch(StrictModel):
    owner_person_id: str | None = None
    status: str | None = None
    sla_due_at: IsoDate = None
    notes: str | None = None
    asset_id: str | None = None
    # #95: a person's grade (MANUAL, never overridden by rules or scans) with its reason, or
    # severity_source "RESET" to hand the finding back to the rules.
    severity: str | None = None
    severity_reason: str | None = Field(None, max_length=2000)
    severity_source: str | None = None


def _severity_values(conn, user: Principal, row: dict, sent: dict) -> dict:
    if "severity_source" in sent:
        if (sent["severity_source"] or "").upper() != "RESET":
            raise HTTPException(400, 'severity_source can only be "RESET" (back to the rules)')
        if sent.get("severity"):
            raise HTTPException(400, "send either a severity or a reset, not both")
        g = vsev.regrade_one(conn, user.tenant_id, row)
        return vsev.grade_values(g)
    sev = (sent.get("severity") or "").strip().upper()
    if sev not in vm.SEVERITIES:
        raise HTTPException(400, f"severity must be one of {', '.join(vm.SEVERITIES)}")
    reason = (sent.get("severity_reason") or "").strip()
    if len(reason) < 3:
        raise HTTPException(400, "say why you are changing the severity (severity_reason), so an "
                                 "auditor can follow the decision")
    return {"severity": sev, "severity_source": "MANUAL", "severity_rule_id": None,
            "severity_reason": reason, "severity_adjusted_at": now_iso()}


def _has_retest(conn, tenant_id: str, vuln_id: str) -> bool:
    ve = t("vulnerability_evidence")
    return conn.execute(select(ve.c.evidence_id).where(
        ve.c.vulnerability_id == vuln_id, ve.c.tenant_id == tenant_id, ve.c.kind == "RETEST")
    ).first() is not None


def _status_values(conn, user: Principal, row: dict, target: str) -> dict:
    """The column changes for a manual status move, or an HTTPException explaining the refusal."""
    if target in ("RISK_ACCEPTED", "FALSE_POSITIVE"):
        raise HTTPException(400, "use Accept risk or Mark false positive for that status")
    if target not in MANUAL_STATUSES:
        raise HTTPException(400, f"status must be one of {', '.join(MANUAL_STATUSES)}")
    current = row["status"]
    if current == target:
        return {}
    if current in ("RISK_ACCEPTED", "FALSE_POSITIVE") and not _can(user, "vulnerabilities", "approve"):
        raise HTTPException(403, "reversing a risk acceptance or false-positive decision needs "
                                 "the approve permission")
    if target == "CLOSED":
        if not _has_retest(conn, user.tenant_id, row["id"]):
            raise HTTPException(409, "upload retest evidence before closing: a manual close must be "
                                     "proven (or let a re-scan close it automatically)")
        return {"status": "CLOSED", "closed_at": now_iso(), "closed_reason": vm.CLOSED_RETESTED,
                "closed_by_user_id": user.user_id}
    values = {"status": target, "closed_at": None, "closed_reason": None, "closed_by_user_id": None}
    if current in ("CLOSED", "FALSE_POSITIVE"):
        values["reopened_count"] = row["reopened_count"] + 1
    return values


@router.patch("/{vuln_id}")
@_safe("update vulnerability")
def update_vulnerability(vuln_id: str, body: VulnPatch,
                         user: Principal = Depends(require("vulnerabilities", "edit"))):
    sent = body.model_dump(exclude_unset=True)
    if not sent:
        raise HTTPException(400, "nothing to update")
    v = t("vulnerabilities")
    if "severity_reason" in sent and not ({"severity", "severity_source"} & set(sent)):
        raise HTTPException(400, "severity_reason goes with a severity")
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id, lock=True)
        values: dict = {}
        effective = row["severity"]
        if "severity" in sent or "severity_source" in sent:
            values.update(_severity_values(conn, user, row, sent))
            effective = values["severity"]
            if effective != row["severity"] and not row["sla_overridden"] \
                    and row["status"] in vm.OPEN_STATUSES:
                days = vm.sla_days(conn, user.tenant_id)
                values["sla_due_at"] = vm.sla_due(row["first_seen_at"], days[effective])
        if "owner_person_id" in sent:
            _must_exist(conn, "people", user.tenant_id, sent["owner_person_id"], "owner")
            values["owner_person_id"] = sent["owner_person_id"]
        if "asset_id" in sent:
            _must_exist(conn, "assets", user.tenant_id, sent["asset_id"], "asset")
            values["asset_id"] = sent["asset_id"]
        if "notes" in sent:
            values["notes"] = (sent["notes"] or "").strip() or None
        if "sla_due_at" in sent:
            if sent["sla_due_at"]:
                values.update(sla_due_at=sent["sla_due_at"][:10], sla_overridden=True)
            else:                                       # back to the policy
                days = vm.sla_days(conn, user.tenant_id)
                values.update(sla_due_at=vm.sla_due(row["first_seen_at"], days[effective]),
                              sla_overridden=False)
        if "status" in sent:
            if sent["status"] is None:
                raise HTTPException(400, "status cannot be empty")
            values.update(_status_values(conn, user, row, sent["status"].upper()))
        if values:
            conn.execute(update(v).where(v.c.id == vuln_id, v.c.tenant_id == user.tenant_id).values(**values))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.updated", entity_type="vulnerability", entity_id=vuln_id,
                 detail={k: v_ for k, v_ in values.items() if k in (
                     "owner_person_id", "status", "sla_due_at", "asset_id", "closed_reason",
                     "severity", "severity_source", "severity_reason")}
                 | ({"from_status": row["status"]} if "status" in values else {})
                 | ({"from_severity": row["severity"], "from_severity_source": row["severity_source"],
                     "scanner_severity": row["scanner_severity"]} if "severity" in values else {}))
    return {"ok": True}


@router.delete("/{vuln_id}")
@_safe("delete vulnerability")
def delete_vulnerability(vuln_id: str, user: Principal = Depends(require("vulnerabilities", "delete"))):
    v = t("vulnerabilities")
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id)
        conn.execute(delete(v).where(v.c.id == vuln_id, v.c.tenant_id == user.tenant_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.deleted", entity_type="vulnerability", entity_id=vuln_id,
                 detail={"title": row["title"], "fingerprint": row["fingerprint"]})
    return {"ok": True}


class AcceptIn(StrictModel):
    reason: str = Field(min_length=3, max_length=4000)
    accepted_until: IsoDate


@router.post("/{vuln_id}/accept")
@_safe("accept vulnerability risk")
def accept_risk(vuln_id: str, body: AcceptIn,
                user: Principal = Depends(require("vulnerabilities", "approve"))):
    until = (body.accepted_until or "")[:10]
    today = _today()
    if not until:
        raise HTTPException(400, "accepted_until is required: a risk acceptance must expire")
    if until <= today:
        raise HTTPException(400, "accepted_until must be in the future")
    if until > add_days(today, vm.MAX_ACCEPT_DAYS):
        raise HTTPException(400, f"a risk can be accepted for at most {vm.MAX_ACCEPT_DAYS} days")
    if not body.reason.strip():
        raise HTTPException(400, "a reason is required")
    v = t("vulnerabilities")
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id, lock=True)
        if row["status"] == "CLOSED":
            raise HTTPException(409, "this vulnerability is closed; there is no risk to accept")
        conn.execute(update(v).where(v.c.id == vuln_id, v.c.tenant_id == user.tenant_id).values(
            status="RISK_ACCEPTED", accepted_until=until, accept_reason=body.reason.strip(),
            accepted_by_user_id=user.user_id, closed_at=None, closed_reason=None,
            closed_by_user_id=None))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.risk_accepted", entity_type="vulnerability", entity_id=vuln_id,
                 detail={"accepted_until": until, "reason": body.reason.strip()[:500],
                         "from_status": row["status"]})
    return {"ok": True, "accepted_until": until}


class FalsePositiveIn(StrictModel):
    reason: str = Field(min_length=3, max_length=4000)


@router.post("/{vuln_id}/false-positive")
@_safe("mark false positive")
def false_positive(vuln_id: str, body: FalsePositiveIn,
                   user: Principal = Depends(require("vulnerabilities", "approve"))):
    if not body.reason.strip():
        raise HTTPException(400, "a reason is required")
    v = t("vulnerabilities")
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id, lock=True)
        conn.execute(update(v).where(v.c.id == vuln_id, v.c.tenant_id == user.tenant_id).values(
            status="FALSE_POSITIVE", decision_note=body.reason.strip(), closed_at=now_iso(),
            closed_reason=vm.CLOSED_FALSE_POSITIVE, closed_by_user_id=user.user_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.false_positive", entity_type="vulnerability", entity_id=vuln_id,
                 detail={"reason": body.reason.strip()[:500], "from_status": row["status"]})
    return {"ok": True}


@router.post("/{vuln_id}/retest-evidence", status_code=201)
@_safe("upload retest evidence")
async def retest_evidence(vuln_id: str, file: UploadFile = File(...), title: str | None = Form(None),
                          close: bool = Form(False), note: str | None = Form(None),
                          user: Principal = Depends(require("vulnerabilities", "edit"))):
    _also(user, "evidence", "add")
    data = await file.read(settings.max_upload_mb * 1024 * 1024 + 1)
    if len(data) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, f"file exceeds {settings.max_upload_mb} MB limit")
    with engine.connect() as conn:                      # 404 before writing to the vault
        row = _get(conn, user.tenant_id, vuln_id)
    if close and row["status"] not in vm.OPEN_STATUSES:
        raise HTTPException(409, f"this vulnerability is {row['status'].lower()}, not open")
    name = file.filename or "retest"
    key, sha, size = storage.save(user.tenant_id, data, name)
    ev_id, file_id, now = str(uuid.uuid4()), str(uuid.uuid4()), now_iso()
    v = t("vulnerabilities")
    try:
        with engine.begin() as conn:
            member_id = _member_id(conn, user)
            conn.execute(insert(t("files")).values(
                id=file_id, tenant_id=user.tenant_id, storage_key=key, original_name=name,
                mime_type=file.content_type, size_bytes=size, sha256=sha,
                uploaded_by_member_id=member_id, created_at=now))
            conn.execute(insert(t("evidence")).values(
                id=ev_id, tenant_id=user.tenant_id,
                title=(title or "").strip() or f"Retest: {row['title']}"[:300],
                evidence_type="Report", file_id=file_id, issued_at=_today(),
                notes=(note or "").strip() or None, created_by_member_id=member_id, created_at=now))
            conn.execute(insert(t("vulnerability_evidence")).values(
                tenant_id=user.tenant_id, vulnerability_id=vuln_id, evidence_id=ev_id, kind="RETEST"))
            if close:
                conn.execute(update(v).where(v.c.id == vuln_id, v.c.tenant_id == user.tenant_id).values(
                    status="CLOSED", closed_at=now_iso(), closed_reason=vm.CLOSED_RETESTED,
                    closed_by_user_id=user.user_id))
            webhooks.emit(conn, tenant_id=user.tenant_id, event_type="evidence.uploaded",
                          data={"evidence_id": ev_id, "title": f"Retest: {row['title']}",
                                "evidence_type": "Report", "valid_until": None})
    except Exception:
        storage.delete(key)
        raise
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.retest_evidence", entity_type="vulnerability",
                 entity_id=vuln_id, detail={"evidence_id": ev_id, "sha256": sha, "closed": close})
    return {"evidence_id": ev_id, "closed": close}


class EvidenceLinkIn(StrictModel):
    kind: str = "OTHER"


@router.post("/{vuln_id}/evidence/{evidence_id}", status_code=201)
@_safe("link evidence to vulnerability")
def link_evidence(vuln_id: str, evidence_id: str, body: EvidenceLinkIn | None = None,
                  user: Principal = Depends(require("vulnerabilities", "edit"))):
    kind = (body.kind if body else "OTHER").upper()
    if kind not in ("RETEST", "REPORT", "OTHER"):
        raise HTTPException(400, "kind must be RETEST, REPORT or OTHER")
    ve = t("vulnerability_evidence")
    with engine.begin() as conn:
        _get(conn, user.tenant_id, vuln_id)
        _must_exist(conn, "evidence", user.tenant_id, evidence_id, "evidence", code=404)
        conn.execute(pg_insert(ve).values(tenant_id=user.tenant_id, vulnerability_id=vuln_id,
                                          evidence_id=evidence_id, kind=kind)
                     .on_conflict_do_update(index_elements=["vulnerability_id", "evidence_id"],
                                            set_={"kind": kind}))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.evidence_linked", entity_type="vulnerability",
                 entity_id=vuln_id, detail={"evidence_id": evidence_id, "kind": kind})
    return {"ok": True}


def _unlink(table: str, col: str, what: str, vuln_id: str, other_id: str, user: Principal,
            action: str) -> dict:
    tb = t(table)
    with engine.begin() as conn:
        _get(conn, user.tenant_id, vuln_id)
        n = conn.execute(delete(tb).where(tb.c.vulnerability_id == vuln_id, tb.c[col] == other_id,
                                          tb.c.tenant_id == user.tenant_id)).rowcount
    if not n:
        raise HTTPException(404, f"that {what} is not linked to this vulnerability")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action=action,
                 entity_type="vulnerability", entity_id=vuln_id, detail={col: other_id})
    return {"ok": True}


def _link(table: str, col: str, ref_table: str, what: str, vuln_id: str, other_id: str,
          user: Principal, action: str) -> dict:
    tb = t(table)
    with engine.begin() as conn:
        _get(conn, user.tenant_id, vuln_id)
        _must_exist(conn, ref_table, user.tenant_id, other_id, what, code=404)
        conn.execute(pg_insert(tb).values(tenant_id=user.tenant_id, vulnerability_id=vuln_id,
                                          **{col: other_id}).on_conflict_do_nothing())
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action=action,
                 entity_type="vulnerability", entity_id=vuln_id, detail={col: other_id})
    return {"ok": True}


@router.delete("/{vuln_id}/evidence/{evidence_id}")
@_safe("unlink evidence")
def unlink_evidence(vuln_id: str, evidence_id: str,
                    user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _unlink("vulnerability_evidence", "evidence_id", "evidence", vuln_id, evidence_id, user,
                   "vulnerability.evidence_unlinked")


@router.post("/{vuln_id}/controls/{control_id}", status_code=201)
@_safe("link control")
def link_control(vuln_id: str, control_id: str,
                 user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _link("vulnerability_controls", "control_id", "controls", "control", vuln_id, control_id,
                 user, "vulnerability.control_linked")


@router.delete("/{vuln_id}/controls/{control_id}")
@_safe("unlink control")
def unlink_control(vuln_id: str, control_id: str,
                   user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _unlink("vulnerability_controls", "control_id", "control", vuln_id, control_id, user,
                   "vulnerability.control_unlinked")


@router.post("/{vuln_id}/risks/{risk_id}", status_code=201)
@_safe("link risk")
def link_risk(vuln_id: str, risk_id: str, user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _link("vulnerability_risks", "risk_id", "risks", "risk", vuln_id, risk_id, user,
                 "vulnerability.risk_linked")


@router.delete("/{vuln_id}/risks/{risk_id}")
@_safe("unlink risk")
def unlink_risk(vuln_id: str, risk_id: str, user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _unlink("vulnerability_risks", "risk_id", "risk", vuln_id, risk_id, user,
                   "vulnerability.risk_unlinked")


@router.post("/{vuln_id}/tasks/{task_id}", status_code=201)
@_safe("link task")
def link_task(vuln_id: str, task_id: str, user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _link("vulnerability_tasks", "task_id", "tasks", "task", vuln_id, task_id, user,
                 "vulnerability.task_linked")


@router.delete("/{vuln_id}/tasks/{task_id}")
@_safe("unlink task")
def unlink_task(vuln_id: str, task_id: str, user: Principal = Depends(require("vulnerabilities", "edit"))):
    return _unlink("vulnerability_tasks", "task_id", "task", vuln_id, task_id, user,
                   "vulnerability.task_unlinked")


def _where(row: dict) -> str:
    w = row["host"] or row["ip_address"] or ""
    if w and row["port"]:
        w += f":{row['port']}" + (f"/{row['protocol']}" if row["protocol"] else "")
    return w or "—"


def _summary_text(row: dict, rule_name: str | None = None) -> str:
    bits = [f"{row['severity']} vulnerability on {_where(row)}"
            + (f" (CVSS {float(row['cvss_score']):.1f})" if row["cvss_score"] is not None else "") + "."]
    # #95: the grade in context, the scanner's own, and what changed it.
    if row.get("severity_source") == "MANUAL":
        bits.append(f"Severity {row['severity']} set by hand (scanner: {row['scanner_severity']}). "
                    f"Reason: {row['severity_reason']}")
    elif row.get("severity_source") == "RULE":
        bits.append(f"Severity {row['severity']} in context (scanner: {row['scanner_severity']}); "
                    f"rule: {rule_name or 'deleted rule'}. {row['severity_reason'] or ''}".rstrip())
    if row["cve_ids"]:
        bits.append("CVE: " + ", ".join(row["cve_ids"]) + ".")
    if row["description"]:
        bits.append(row["description"][:3000])
    return "\n\n".join(bits)


class FindingFromVuln(StrictModel):
    title: str | None = None
    control_id: str | None = None
    owner_person_id: str | None = None
    kind: str | None = None


def _rule_name(conn, tenant_id: str, row: dict) -> str | None:
    if not row.get("severity_rule_id"):
        return None
    r = t("vuln_severity_rules")
    return conn.execute(select(r.c.name).where(r.c.id == row["severity_rule_id"],
                                               r.c.tenant_id == tenant_id)).scalar()


def _next_finding_ref(conn, tenant_id: str) -> str:
    f = t("findings")
    refs = conn.execute(select(f.c.reference).where(
        f.c.tenant_id == tenant_id, f.c.reference.like("VF-%"))).scalars().all()
    nums = [int(r[3:]) for r in refs if r and r[3:].isdigit()]
    return f"VF-{(max(nums) + 1 if nums else 1):04d}"


@router.post("/{vuln_id}/finding", status_code=201)
@_safe("raise finding from vulnerability")
def raise_finding(vuln_id: str, body: FindingFromVuln | None = None,
                  user: Principal = Depends(require("vulnerabilities", "edit"))):
    body = body or FindingFromVuln()
    if body.kind and body.kind not in ("MINOR_NONCONFORMITY", "MAJOR_NONCONFORMITY", "OBSERVATION",
                                       "EXCEPTION"):
        raise HTTPException(400, "kind must be MINOR_NONCONFORMITY, MAJOR_NONCONFORMITY, "
                                 "OBSERVATION or EXCEPTION")
    f, vf, vc = t("findings"), t("vulnerability_findings"), t("vulnerability_controls")
    fid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id)
        _must_exist(conn, "controls", user.tenant_id, body.control_id, "control")
        _must_exist(conn, "people", user.tenant_id, body.owner_person_id, "owner")
        control_id = body.control_id or conn.execute(select(vc.c.control_id).where(
            vc.c.vulnerability_id == vuln_id, vc.c.tenant_id == user.tenant_id)
            .order_by(vc.c.created_at)).scalar()
        for attempt in range(3):
            ref = _next_finding_ref(conn, user.tenant_id)
            try:
                with conn.begin_nested():
                    # Org-level finding: no assessment, so tenant_id is set explicitly.
                    conn.execute(insert(f).values(
                        id=fid, tenant_id=user.tenant_id, reference=ref,
                        title=(body.title or "").strip() or f"Vulnerability: {row['title']}"[:300],
                        description=_summary_text(row, _rule_name(conn, user.tenant_id, row)),
                        recommendation=row["remediation"],
                        kind=body.kind, risk_rating=FINDING_RATING[row["severity"]],
                        control_id=control_id,
                        owner_person_id=body.owner_person_id or row["owner_person_id"],
                        due_at=row["sla_due_at"], status="open", created_at=now, updated_at=now))
                break
            except IntegrityError:
                if attempt == 2:
                    raise HTTPException(409, "could not allocate a finding reference — try again")
        conn.execute(insert(vf).values(tenant_id=user.tenant_id, vulnerability_id=vuln_id, finding_id=fid))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="vulnerability.finding_raised", entity_type="vulnerability", entity_id=vuln_id,
                 detail={"finding_id": fid, "reference": ref})
    return {"id": fid, "reference": ref}


class RiskFromVuln(StrictModel):
    title: str | None = None
    owner_person_id: str | None = None
    category: str | None = None


@router.post("/{vuln_id}/risk", status_code=201)
@_safe("create risk from vulnerability")
def create_risk(vuln_id: str, body: RiskFromVuln | None = None,
                user: Principal = Depends(require("vulnerabilities", "edit"))):
    _also(user, "risks", "add")
    body = body or RiskFromVuln()
    rk, vr = t("risks"), t("vulnerability_risks")
    rid, now = str(uuid.uuid4()), now_iso()
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id)
        _must_exist(conn, "people", user.tenant_id, body.owner_person_id, "owner")
        lk, im = RISK_SCORE[row["severity"]]
        conn.execute(insert(rk).values(
            id=rid, tenant_id=user.tenant_id,
            title=(body.title or "").strip() or f"Exploitable vulnerability: {row['title']}"[:300],
            description=_summary_text(row, _rule_name(conn, user.tenant_id, row)), category=body.category,
            owner_person_id=body.owner_person_id or row["owner_person_id"],
            inherent_likelihood=lk, inherent_impact=im, treatment="PENDING", status="OPEN",
            note=f"Raised from the vulnerability register ({row['rule_source']}).",
            created_at=now, updated_at=now))
        conn.execute(insert(vr).values(tenant_id=user.tenant_id, vulnerability_id=vuln_id, risk_id=rid))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="risk.created",
                 entity_type="risk", entity_id=rid,
                 detail={"title": f"Exploitable vulnerability: {row['title']}"[:200],
                         "from_vulnerability": vuln_id})
    return {"id": rid}


class TaskFromVuln(StrictModel):
    title: str | None = None
    assignee_person_id: str | None = None
    next_due_at: IsoDate = None


@router.post("/{vuln_id}/task", status_code=201)
@_safe("create task from vulnerability")
def create_task(vuln_id: str, body: TaskFromVuln | None = None,
                user: Principal = Depends(require("vulnerabilities", "edit"))):
    _also(user, "tasks", "add")
    body = body or TaskFromVuln()
    tk, tr, vt_ = t("tasks"), t("task_runs"), t("vulnerability_tasks")
    task_id = str(uuid.uuid4())
    with engine.begin() as conn:
        row = _get(conn, user.tenant_id, vuln_id)
        _must_exist(conn, "people", user.tenant_id, body.assignee_person_id, "assignee")
        due = body.next_due_at or row["sla_due_at"]
        conn.execute(insert(tk).values(
            id=task_id, tenant_id=user.tenant_id,
            title=(body.title or "").strip() or f"Remediate: {row['title']}"[:300],
            description=(row["remediation"] or "") + f"\n\nAffected: {_where(row)}",
            assignee_person_id=body.assignee_person_id or row["owner_person_id"],
            next_due_at=due, status="active", created_at=now_iso()))
        if due:
            conn.execute(insert(tr).values(id=str(uuid.uuid4()), tenant_id=user.tenant_id,
                                           task_id=task_id, due_at=due, status="pending"))
        conn.execute(insert(vt_).values(tenant_id=user.tenant_id, vulnerability_id=vuln_id, task_id=task_id))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="task.created",
                 entity_type="task", entity_id=task_id, detail={"from_vulnerability": vuln_id})
    return {"id": task_id}
