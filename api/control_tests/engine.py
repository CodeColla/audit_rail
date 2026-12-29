"""Run control tests, detect drift, raise alerts and findings (#37).

One run = one short transaction: resolve the source, evaluate (DB reads only), append a
`control_test_runs` row, update the test, then findings and alerts — all committed together, so
an alert can never describe a run that rolled back.

Rules (PLAN §5.8):

  SKIP   no active connection of the source (or the evaluator found nothing in scope)
  ERROR  the source's last sync failed, its data is older than 2x its interval, the data the
         test needs is missing, or the evaluator raised
  PASS / FAIL   otherwise

  baseline = the latest non-SKIP run that no exception suppressed
  drift    = baseline PASS → now FAIL (or ERROR, when `count_error_as_drift`)
  new failure = now FAIL, and the baseline was not FAIL — or the previous run was suppressed,
             i.e. an exception just lapsed on a test that is still failing

An active exception (not revoked, not expired) keeps recording runs but suppresses drift,
alerts and findings on a failing run, and the run records `suppressed_by_exception_id`.
Because the baseline skips suppressed runs, a drift that happened under an exception surfaces
the moment the exception ends.

Alerts (drift or new failure): an in-app notification `control_test_drift` to each linked
control's owner login, else the test owner's, else the Super Admin's; an outbox email (a no-op
while SMTP is off); webhooks `control_test.failed` (a failing run) and `control_test.drifted`.

Findings: a failing, unsuppressed run with `auto_create_finding` opens one finding (if no open
`control_test_findings` link exists); a PASS resolves the link and leaves the finding open for a
human to close after the CAPA effectiveness check.
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import and_, func, insert, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from api.control_tests import catalog, custom, sources
from api.control_tests.base import (MAX_REFS, CannotEvaluate, EvalContext, NotApplicable, Outcome)
from api.core import activity, webhooks
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import add_days, now_iso
from api.domain import email_outbox

MAX_EXCEPTION_DAYS = 90
FINDING_PREFIX = "CT-"


def _plus_minutes(iso: str, minutes: int) -> str:
    base = dt.datetime.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S")
    return (base + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── the catalogue, per organisation ─────────────────────────────────────────────────────

def ensure_catalog(conn, tenant_id: str, now: str | None = None) -> int:
    """Give this organisation a row for every catalogue test it lacks; returns how many were
    added. A new row is linked to the catalogue's default controls that exist here; an existing
    row keeps its links and settings (only its code-owned name and text are refreshed)."""
    now = now or now_iso()
    ct, ctc, c = t("control_tests"), t("control_test_controls"), t("controls")
    have = {r["test_key"]: dict(r) for r in conn.execute(
        select(ct.c.id, ct.c.test_key, ct.c.name, ct.c.description, ct.c.source_type)
        .where(ct.c.tenant_id == tenant_id)).mappings()}
    added = 0
    for d in catalog.all_tests():
        cur = have.get(d.key)
        if cur:
            if (cur["name"], cur["description"], cur["source_type"]) != (d.name, d.description, d.source_type):
                conn.execute(update(ct).where(ct.c.id == cur["id"], ct.c.tenant_id == tenant_id)
                             .values(name=d.name, description=d.description, source_type=d.source_type))
            continue
        new_id = conn.execute(pg_insert(ct).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, test_key=d.key, name=d.name,
            description=d.description, source_type=d.source_type,
            interval_minutes=d.default_interval_minutes, next_run_at=now, created_at=now,
            updated_at=now).on_conflict_do_nothing(index_elements=["tenant_id", "test_key"])
            .returning(ct.c.id)).scalar()
        if new_id is None:                     # another request created it a moment ago
            continue
        added += 1
        if d.default_control_codes:
            for cid in conn.execute(select(c.c.id).where(
                    c.c.tenant_id == tenant_id, c.c.code.in_(d.default_control_codes),
                    c.c.status == "active")).scalars():
                conn.execute(pg_insert(ctc).values(tenant_id=tenant_id, test_id=new_id,
                                                   control_id=cid).on_conflict_do_nothing())
    return added


# ── exceptions ──────────────────────────────────────────────────────────────────────────

def active_exception(conn, tenant_id: str, test_id: str, now: str) -> dict | None:
    ex = t("control_test_exceptions")
    row = conn.execute(select(ex).where(
        ex.c.tenant_id == tenant_id, ex.c.test_id == test_id, ex.c.revoked_at.is_(None),
        ex.c.expires_at > now).order_by(ex.c.expires_at.desc()).limit(1)).mappings().first()
    return dict(row) if row else None


def active_exceptions(conn, tenant_id: str, now: str) -> dict[str, dict]:
    """test id → its active exception, for list screens."""
    ex = t("control_test_exceptions")
    out: dict[str, dict] = {}
    for r in conn.execute(select(ex).where(
            ex.c.tenant_id == tenant_id, ex.c.revoked_at.is_(None), ex.c.expires_at > now)
            .order_by(ex.c.expires_at)).mappings():
        out[r["test_id"]] = dict(r)
    return out


# ── evaluation ──────────────────────────────────────────────────────────────────────────

def _evaluate(conn, tenant_id: str, row: dict, now: str) -> tuple[str, Outcome, list[str]]:
    """(result, outcome, source connector ids). Never raises."""
    if custom.is_custom(row):                                       # [1.6.0 #92]
        try:
            with conn.begin_nested():
                return custom.evaluate(conn, tenant_id, row, now)
        except Exception as e:  # noqa: BLE001 — a broken evaluation is an ERROR run, never a crash
            logger.error(f"custom control test {row['test_key']} raised for tenant {tenant_id}: {e!r}")
            return "ERROR", Outcome("ERROR", "The test could not be evaluated — see the server log."), []
    d = catalog.get(row["test_key"])
    if d is None:
        return "SKIP", Outcome("SKIP", "This test is no longer part of AuditRail's catalogue."), []
    src = sources.resolve(conn, tenant_id, d.source_type, now)
    if src.status == "NONE":
        return "SKIP", Outcome("SKIP", src.message), src.connector_ids
    if src.status == "ERROR":
        return "ERROR", Outcome("ERROR", src.message), src.connector_ids
    ctx = EvalContext(conn=conn, tenant_id=tenant_id, params=d.params(row["parameters"]),
                      connector_ids=src.connector_ids, now=now)
    try:
        with conn.begin_nested():       # an evaluator's SQL error must not poison the run's txn
            out = d.evaluate(ctx)
        if out.result not in ("PASS", "FAIL"):
            raise ValueError(f"evaluator returned {out.result!r}")
        out.details = {**(out.details or {}), "parameters": ctx.params}
        return out.result, out, src.connector_ids
    except CannotEvaluate as e:
        return "ERROR", Outcome("ERROR", str(e), {"parameters": ctx.params}), src.connector_ids
    except NotApplicable as e:
        return "SKIP", Outcome("SKIP", str(e), {"parameters": ctx.params}), src.connector_ids
    except Exception as e:  # noqa: BLE001 — a broken evaluator is an ERROR run, never a crash
        logger.error(f"control test {row['test_key']} raised for tenant {tenant_id}: {e!r}")
        return "ERROR", Outcome("ERROR", "The test could not be evaluated — see the server log."), \
            src.connector_ids


def _history(conn, tenant_id: str, test_id: str) -> tuple[dict | None, dict | None]:
    """(previous non-SKIP run, baseline = previous non-SKIP unsuppressed run)."""
    r = t("control_test_runs")
    base = select(r.c.id, r.c.result, r.c.suppressed_by_exception_id).where(
        r.c.tenant_id == tenant_id, r.c.test_id == test_id, r.c.result != "SKIP")
    order = (r.c.started_at.desc(), r.c.seq.desc())
    prev = conn.execute(base.order_by(*order).limit(1)).mappings().first()
    baseline = conn.execute(base.where(r.c.suppressed_by_exception_id.is_(None))
                            .order_by(*order).limit(1)).mappings().first()
    return (dict(prev) if prev else None), (dict(baseline) if baseline else None)


def linked_controls(conn, tenant_id: str, test_id: str) -> list[dict]:
    ctc, c = t("control_test_controls"), t("controls")
    return [dict(x) for x in conn.execute(
        select(c.c.id, c.c.code, c.c.statement, c.c.owner_person_id, c.c.owner_member_id,
               c.c.applicability, c.c.status)
        .select_from(ctc.join(c, and_(c.c.id == ctc.c.control_id, c.c.tenant_id == ctc.c.tenant_id)))
        .where(ctc.c.tenant_id == tenant_id, ctc.c.test_id == test_id)
        .order_by(c.c.code)).mappings()]


def run_test_in(conn, tenant_id: str, row: dict, *, triggered_by: str = "SCHEDULED",
                now: str | None = None) -> dict:
    """Run one test inside the caller's transaction and tenant scope. Returns the run plus what
    it caused: `{run, alerted, notified, finding_id, finding_created, finding_resolved}`."""
    frozen = now is not None             # tests pin the clock; real runs stamp the finish time
    now = now or now_iso()
    started = now
    result, out, connector_ids = _evaluate(conn, tenant_id, row, now)
    prev, baseline = _history(conn, tenant_id, row["id"])
    exc = active_exception(conn, tenant_id, row["id"], now)
    failing = result == "FAIL" or (result == "ERROR" and row["count_error_as_drift"])
    suppressed = exc is not None and result in ("FAIL", "ERROR")
    is_drift = (not suppressed and failing and baseline is not None
                and baseline["result"] == "PASS")
    new_failure = (not suppressed and result == "FAIL"
                   and (baseline is None or baseline["result"] != "FAIL"
                        or bool(prev and prev["suppressed_by_exception_id"])))

    details = dict(out.details or {})
    details["failing_total"] = len(out.failing)
    if suppressed:
        details["exception"] = {"id": exc["id"], "expires_at": exc["expires_at"]}
    run_id = str(uuid.uuid4())
    runs, ct = t("control_test_runs"), t("control_tests")
    conn.execute(insert(runs).values(
        id=run_id, tenant_id=tenant_id, test_id=row["id"], triggered_by=triggered_by,
        started_at=started, finished_at=now if frozen else now_iso(), result=result,
        previous_result=prev["result"] if prev else None, is_drift=is_drift,
        summary=(out.summary or result)[:2000], details=details,
        failing_refs=out.failing[:MAX_REFS], source_connector_ids=connector_ids,
        suppressed_by_exception_id=exc["id"] if suppressed else None))
    vals = {"last_result": result, "last_run_at": now,
            "next_run_at": _plus_minutes(now, row["interval_minutes"])}
    if result == "PASS":
        vals["last_pass_at"] = now
    elif result == "FAIL":
        vals["last_fail_at"] = now
    if is_drift:
        vals["last_drift_at"] = now
    conn.execute(update(ct).where(ct.c.id == row["id"], ct.c.tenant_id == tenant_id).values(**vals))

    run = {"id": run_id, "test_id": row["id"], "triggered_by": triggered_by, "started_at": started,
           "result": result, "previous_result": prev["result"] if prev else None,
           "is_drift": is_drift, "summary": out.summary, "details": details,
           "failing_refs": out.failing[:MAX_REFS], "source_connector_ids": connector_ids,
           "suppressed_by_exception_id": exc["id"] if suppressed else None}
    controls = linked_controls(conn, tenant_id, row["id"])
    effect = {"run": run, "alerted": False, "notified": [], "finding_id": None,
              "finding_created": False, "finding_resolved": False, "evidence_id": None}

    if result == "FAIL" and not suppressed:
        fid, created = _open_finding(conn, tenant_id, row, controls, run, now)
        effect.update(finding_id=fid, finding_created=created)
    elif result == "PASS":
        effect["finding_resolved"] = _resolve_finding(conn, tenant_id, row["id"], now)
        if custom.is_custom(row):                                   # [1.6.0 #92] evidence on PASS
            effect["evidence_id"] = custom.write_pass_evidence(conn, tenant_id, row, run, prev,
                                                               controls, now)

    if is_drift or new_failure:
        effect["alerted"] = True
        effect["notified"] = _alert(conn, tenant_id, row, controls, run, is_drift=is_drift,
                                    new_failure=new_failure)
    return effect


# ── findings ────────────────────────────────────────────────────────────────────────────

def _next_finding_ref(conn, tenant_id: str) -> str:
    f = t("findings")
    refs = conn.execute(select(f.c.reference).where(
        f.c.tenant_id == tenant_id, f.c.reference.like(f"{FINDING_PREFIX}%"))).scalars().all()
    nums = [int(r[len(FINDING_PREFIX):]) for r in refs if r and r[len(FINDING_PREFIX):].isdigit()]
    return f"{FINDING_PREFIX}{(max(nums) + 1 if nums else 1):04d}"


def _open_finding(conn, tenant_id: str, row: dict, controls: list[dict], run: dict,
                  now: str) -> tuple[str | None, bool]:
    ctf = t("control_test_findings")
    open_link = conn.execute(select(ctf.c.finding_id).where(
        ctf.c.tenant_id == tenant_id, ctf.c.test_id == row["id"],
        ctf.c.resolved_at.is_(None))).scalar()
    if open_link:
        conn.execute(update(ctf).where(ctf.c.test_id == row["id"], ctf.c.finding_id == open_link,
                                       ctf.c.tenant_id == tenant_id)
                     .values(last_failing_run_id=run["id"]))
        return open_link, False
    if not row["auto_create_finding"]:
        return None, False
    f = t("findings")
    ctl = next((c for c in controls if c["status"] == "active"), controls[0] if controls else None)
    owner = (ctl or {}).get("owner_person_id") or row["owner_person_id"]
    fid = str(uuid.uuid4())
    for attempt in range(3):
        ref = _next_finding_ref(conn, tenant_id)
        try:
            with conn.begin_nested():
                # Org-level finding (no assessment), so tenant_id is explicit.
                conn.execute(insert(f).values(
                    id=fid, tenant_id=tenant_id, reference=ref,
                    title=f"Automated test failing: {row['name']}"[:300],
                    description=run["summary"],
                    recommendation=("Fix the failing items listed on the control test, then let "
                                    "the test run again; record the root cause and corrective "
                                    "action here and close the finding once the fix is verified."),
                    kind="OBSERVATION", control_id=ctl["id"] if ctl else None,
                    owner_person_id=owner, due_at=add_days(now[:10], row["finding_due_days"]),
                    status="open", created_at=now, updated_at=now))
                conn.execute(insert(ctf).values(
                    tenant_id=tenant_id, test_id=row["id"], finding_id=fid, opened_at=now,
                    last_failing_run_id=run["id"]))
            return fid, True
        except IntegrityError:
            # A concurrent run took the reference, or opened the link first (uq_ctf_open).
            again = conn.execute(select(ctf.c.finding_id).where(
                ctf.c.tenant_id == tenant_id, ctf.c.test_id == row["id"],
                ctf.c.resolved_at.is_(None))).scalar()
            if again:
                return again, False
            if attempt == 2:
                raise
    return None, False


def _resolve_finding(conn, tenant_id: str, test_id: str, now: str) -> bool:
    ctf = t("control_test_findings")
    res = conn.execute(update(ctf).where(ctf.c.tenant_id == tenant_id, ctf.c.test_id == test_id,
                                         ctf.c.resolved_at.is_(None)).values(resolved_at=now))
    return bool(res.rowcount)


# ── alerts ──────────────────────────────────────────────────────────────────────────────

def recipients(conn, tenant_id: str, row: dict, controls: list[dict]) -> list[dict]:
    """`[{user_id, email, via}]`: the linked controls' owners' logins (owner person, else owner
    member), else the test owner's login, else the Super Admin. notifications.user_id is NOT
    NULL, so an owner who is a person without a login is passed over, never silently dropped."""
    ppl, tm, users = t("people"), t("tenant_members"), t("users")
    out: dict[str, dict] = {}

    def person_login(pid: str | None) -> tuple[str | None, str | None]:
        if not pid:
            return None, None
        p = conn.execute(select(ppl.c.user_id, ppl.c.email).where(
            ppl.c.id == pid, ppl.c.tenant_id == tenant_id)).mappings().first()
        return (p["user_id"], p["email"]) if p else (None, None)

    for c in controls:
        if c["status"] != "active":
            continue
        uid, email = person_login(c["owner_person_id"])
        if not uid and c["owner_member_id"]:
            uid = conn.execute(select(tm.c.user_id).where(
                tm.c.id == c["owner_member_id"], tm.c.tenant_id == tenant_id)).scalar()
        if uid and uid not in out:
            out[uid] = {"user_id": uid, "email": email, "via": f"owner of {c['code']}"}
    if not out:
        uid, email = person_login(row["owner_person_id"])
        if uid:
            out[uid] = {"user_id": uid, "email": email, "via": "test owner"}
    if not out:
        uid = conn.execute(select(t("tenants").c.super_admin_user_id).where(
            t("tenants").c.id == tenant_id)).scalar()
        if uid:
            out[uid] = {"user_id": uid, "email": None, "via": "super admin"}
    for r in out.values():
        if not r["email"]:
            r["email"] = conn.execute(select(users.c.email).where(users.c.id == r["user_id"])).scalar()
    return list(out.values())


def _alert(conn, tenant_id: str, row: dict, controls: list[dict], run: dict, *,
           is_drift: bool, new_failure: bool) -> list[str]:
    codes = [c["code"] for c in controls]
    if is_drift and run["result"] == "FAIL":
        title = f"Control drift: {row['name']} was passing and is now failing"
    elif is_drift:
        title = f"Control drift: {row['name']} was passing and can no longer be verified"
    else:
        title = f"Control test failing: {row['name']}"
    body = run["summary"] + (f" Controls: {', '.join(codes)}." if codes else "")
    now = now_iso()
    notified = []
    for r in recipients(conn, tenant_id, row, controls):
        conn.execute(insert(t("notifications")).values(
            id=str(uuid.uuid4()), tenant_id=tenant_id, user_id=r["user_id"],
            type="control_test_drift", title=title[:300], body=body[:2000],
            entity_type="control_test", entity_id=row["id"], created_at=now))
        notified.append(r["user_id"])
        email_outbox.enqueue(
            conn, tenant_id=tenant_id, recipient=r["email"], subject=title[:300],
            body=body + "\n\nOpen Compliance → Control tests in AuditRail for the failing items.",
            template="control_test_drift", dedupe_key=f"control-test:{run['id']}:{r['user_id']}",
            entity_type="control_test", entity_id=row["id"])
    data = {"test_id": row["id"], "test_key": row["test_key"], "name": row["name"],
            "run_id": run["id"], "result": run["result"], "previous_result": run["previous_result"],
            "is_drift": is_drift, "summary": run["summary"], "controls": codes,
            "failing_total": run["details"].get("failing_total", 0)}
    if run["result"] == "FAIL":
        webhooks.emit(conn, tenant_id=tenant_id, event_type="control_test.failed", data=data)
    if is_drift:
        webhooks.emit(conn, tenant_id=tenant_id, event_type="control_test.drifted", data=data)
    return notified


# ── entry points ────────────────────────────────────────────────────────────────────────

def get_test(conn, tenant_id: str, test_id: str) -> dict | None:
    ct = t("control_tests")
    r = conn.execute(select(ct).where(ct.c.id == test_id, ct.c.tenant_id == tenant_id)
                     ).mappings().first()
    return dict(r) if r else None


def run_test(tenant_id: str, test_id: str, *, triggered_by: str = "MANUAL",
             now: str | None = None) -> dict | None:
    """Run one test in its own transaction. None when the test is not this tenant's."""
    with tenant_scope(tenant_id), engine.begin() as conn:
        row = get_test(conn, tenant_id, test_id)
        if row is None:
            return None
        return run_test_in(conn, tenant_id, row, triggered_by=triggered_by, now=now)


def due_tests(conn, tenant_id: str, now: str) -> list[dict]:
    ct = t("control_tests")
    return [dict(r) for r in conn.execute(select(ct).where(
        ct.c.tenant_id == tenant_id, ct.c.enabled.is_(True),
        or_(ct.c.next_run_at.is_(None), ct.c.next_run_at <= now))
        .order_by(ct.c.next_run_at.nulls_first(), ct.c.test_key)).mappings()]


def _counts() -> dict:
    return {"ran": 0, "pass": 0, "fail": 0, "error": 0, "skip": 0, "drift": 0, "alerts": 0,
            "findings": 0}


def run_each(tenant_id: str, test_ids: list[str], *, triggered_by: str,
             now: str | None = None) -> dict:
    """Run these tests one after another, each in its own transaction so one failure cannot
    undo the others; a test that is gone or disabled by now is skipped. Never raises. Counts
    by result, drift, alerts and findings opened."""
    out = _counts()
    for tid in test_ids:
        try:
            with tenant_scope(tenant_id), engine.begin() as conn:
                row = get_test(conn, tenant_id, tid)
                if row is None or not row["enabled"]:
                    continue
                eff = run_test_in(conn, tenant_id, row, triggered_by=triggered_by, now=now)
        except Exception as e:  # noqa: BLE001 — the next test still runs
            logger.error(f"control test {tid} failed to run for tenant {tenant_id}: {e!r}")
            continue
        out["ran"] += 1
        out[eff["run"]["result"].lower()] += 1
        out["drift"] += int(eff["run"]["is_drift"])
        out["alerts"] += int(eff["alerted"])
        out["findings"] += int(eff["finding_created"])
    return out


# ── Run all (#97) ───────────────────────────────────────────────────────────────────────

def enabled_test_ids(conn, tenant_id: str) -> list[str]:
    """Every enabled test of the organisation, whatever defines it (the catalogue today, custom
    checks with #92), in a stable order."""
    ct = t("control_tests")
    return list(conn.execute(select(ct.c.id).where(
        ct.c.tenant_id == tenant_id, ct.c.enabled.is_(True))
        .order_by(ct.c.source_type, ct.c.test_key, ct.c.id)).scalars())


def _run_all_key(tenant_id: str) -> str:
    return f"ct-run-all:{tenant_id}"


def try_lock_run_all(tenant_id: str):
    """One "Run all" in flight per organisation, across API workers: a session-level advisory
    lock on a connection of its own, held until `unlock_run_all`. Returns that connection, or
    None when another run-all holds the lock."""
    lock = engine.connect()
    try:
        got = lock.execute(text("SELECT pg_try_advisory_lock(hashtext(:k))"),
                           {"k": _run_all_key(tenant_id)}).scalar()
        # Session-level: the lock outlives this commit, and the connection is not left idle in
        # a transaction for the length of the run.
        lock.commit()
    except Exception:
        lock.close()
        raise
    if not got:
        lock.close()
        return None
    return lock


def unlock_run_all(lock, tenant_id: str) -> None:
    try:
        lock.execute(text("SELECT pg_advisory_unlock(hashtext(:k))"), {"k": _run_all_key(tenant_id)})
        lock.commit()
    except Exception:
        # The pool's reset on return does not drop session locks, so a connection whose unlock
        # failed must not go back to it: invalidating ends the session, and the lock with it.
        lock.invalidate()
        raise
    finally:
        lock.close()


def run_all(tenant_id: str, test_ids: list[str], *, lock, actor_user_id: str | None) -> dict:
    """The BackgroundTasks body of POST /control-tests/run-all: run `test_ids` as MANUAL runs,
    write ONE activity entry with the counts, then release the lock. Never raises."""
    out = _counts()
    try:
        out = run_each(tenant_id, test_ids, triggered_by="MANUAL")
    except Exception as e:  # noqa: BLE001
        logger.error(f"control tests: run all failed for tenant {tenant_id}: {e!r}")
    finally:
        try:
            unlock_run_all(lock, tenant_id)
        except Exception as e:  # noqa: BLE001
            logger.error(f"control tests: releasing the run-all lock failed for tenant {tenant_id}: {e!r}")
    try:
        activity.log(tenant_id=tenant_id, actor_user_id=actor_user_id, action="control_test.run_all",
                     entity_type="control_test", detail={"queued": len(test_ids), **out})
    except Exception as e:  # noqa: BLE001
        logger.error(f"control tests: logging the run-all failed for tenant {tenant_id}: {e!r}")
    return out


def run_due_for(tenant_id: str, now: str | None = None) -> dict:
    """One organisation's scheduled pass: seed the catalogue, then run every due test, each in
    its own transaction so one failure cannot undo the others. Never raises. Writes ONE
    activity entry for the pass (the hash chain locks per tenant), not one per test."""
    now = now or now_iso()
    try:
        with tenant_scope(tenant_id), engine.begin() as conn:
            ensure_catalog(conn, tenant_id, now)
            due = [r["id"] for r in due_tests(conn, tenant_id, now)]
    except Exception as e:  # noqa: BLE001
        logger.error(f"control tests: listing due tests failed for tenant {tenant_id}: {e!r}")
        return _counts()
    out = run_each(tenant_id, due, triggered_by="SCHEDULED", now=now)
    if out["ran"]:
        activity.log(tenant_id=tenant_id, actor_user_id=None, action="control_test.scheduled_run",
                     entity_type="control_test", detail=out)
    return out


# ── for readiness and the control page ──────────────────────────────────────────────────

def tests_by_control(conn, tenant_id: str, now: str | None = None) -> dict[str, dict]:
    """control id → `{tests: [{id, name, last_result, exception}], failing: bool,
    failing_tests: [names]}` over ENABLED tests. `failing` = every test of the control is FAIL
    with no active exception: the readiness rule for a clause going stale on a failing test."""
    now = now or now_iso()
    ctc, ct = t("control_test_controls"), t("control_tests")
    exc = active_exceptions(conn, tenant_id, now)
    out: dict[str, dict] = {}
    for r in conn.execute(
            select(ctc.c.control_id, ct.c.id, ct.c.name, ct.c.last_result, ct.c.last_run_at)
            .select_from(ctc.join(ct, and_(ct.c.id == ctc.c.test_id, ct.c.tenant_id == ctc.c.tenant_id)))
            .where(ctc.c.tenant_id == tenant_id, ct.c.enabled.is_(True))
            .order_by(ct.c.name)).mappings():
        e = out.setdefault(r["control_id"], {"tests": []})
        e["tests"].append({"id": r["id"], "name": r["name"], "last_result": r["last_result"],
                           "last_run_at": r["last_run_at"], "exception": r["id"] in exc})
    for e in out.values():
        e["failing"] = all(x["last_result"] == "FAIL" and not x["exception"] for x in e["tests"])
        e["failing_tests"] = [x["name"] for x in e["tests"] if e["failing"]]
    return out


def counts(conn, tenant_id: str, now: str | None = None) -> dict:
    """Headline numbers for the Control tests screen and the dashboard."""
    now = now or now_iso()
    ct, runs = t("control_tests"), t("control_test_runs")
    by = dict(conn.execute(select(ct.c.last_result, func.count()).where(
        ct.c.tenant_id == tenant_id, ct.c.enabled.is_(True)).group_by(ct.c.last_result)).all())
    since = (dt.datetime.strptime(now[:19], "%Y-%m-%dT%H:%M:%S") - dt.timedelta(days=7)
             ).strftime("%Y-%m-%dT%H:%M:%SZ")
    drifted = conn.execute(select(func.count(func.distinct(runs.c.test_id))).where(
        runs.c.tenant_id == tenant_id, runs.c.is_drift.is_(True), runs.c.started_at >= since)).scalar()
    return {"passing": by.get("PASS", 0), "failing": by.get("FAIL", 0), "errors": by.get("ERROR", 0),
            "skipped": by.get("SKIP", 0), "not_run": by.get(None, 0), "drifted_7d": drifted,
            "exceptions_active": len(active_exceptions(conn, tenant_id, now)),
            "disabled": conn.execute(select(func.count()).select_from(ct).where(
                ct.c.tenant_id == tenant_id, ct.c.enabled.is_(False))).scalar()}
