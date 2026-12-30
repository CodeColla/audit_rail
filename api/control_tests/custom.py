"""Custom Fleet / osquery checks as control tests (#92): evaluation and PASS evidence.

A `custom_fleet.<slug>` test is not in the catalogue; engine._evaluate hands it here.

  SKIP   the check is disabled or deleted, or the organisation has no bundled Fleet
  ERROR  the bundled Fleet's last sync failed or its data is stale (#97's window), the check was
         never pushed to Fleet, or no host of its platforms has reported a result yet
  FAIL   any host of its platforms fails the policy (failing_refs: kind host)
  PASS   otherwise

Only the bundled Fleet counts (Decision 7): custom checks are never pushed to an external one, so
an external Fleet's results could not be this check's.

Evidence on PASS (`write_pass_evidence`, custom checks only in 1.6.0): an `evidence` row with a
CSV of the per-host results, linked to the run (`control_test_evidence`) and to the test's
linked controls (`evidence_controls`). Written when the previous run was not a PASS, and
otherwise at most once per 24 hours, so a long passing streak leaves a daily record, not one per
run.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import uuid

from sqlalchemy import and_, func, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.control_tests import sources
from api.control_tests.base import Outcome, plural, ref
from api.core import storage
from api.core.database import t
from api.core.logging import logger
from api.core.util import add_days
from api.domain import custom_checks as cc

EVIDENCE_EVERY_HOURS = 24
EVIDENCE_VALID_DAYS = 30


def bundled_source(conn, tenant_id: str, now: str) -> sources.SourceState:
    c = t("connectors")
    rows = [dict(r) for r in conn.execute(
        select(c.c.id, c.c.name, c.c.connector_type, c.c.status, c.c.sync_interval_minutes,
               c.c.last_success_at)
        .where(c.c.tenant_id == tenant_id, c.c.connector_type == "fleet", c.c.mode == "BUNDLED",
               c.c.status.in_(sources.USABLE)).order_by(c.c.name)).mappings()]
    if not rows:
        return sources.SourceState("NONE", "Custom checks run on the bundled Fleet, and it is not "
                                           "enabled. Enable it under Security → Servers.")
    return sources._health(conn, tenant_id, rows, now)


def _names(items: list[str], limit: int = 10) -> str:
    return ", ".join(items[:limit]) + ("…" if len(items) > limit else "")


def evaluate(conn, tenant_id: str, row: dict, now: str) -> tuple[str, Outcome, list[str]]:
    chk = cc.by_test(conn, tenant_id, row["id"])
    if chk is None:
        return "SKIP", Outcome("SKIP", "The custom check behind this test no longer exists."), []
    if chk["deleted_at"]:
        return "SKIP", Outcome("SKIP", "This custom check was deleted; its history is kept."), []
    if not chk["enabled"]:
        return "SKIP", Outcome("SKIP", "This custom check is disabled."), []
    src = bundled_source(conn, tenant_id, now)
    if src.status == "NONE":
        return "SKIP", Outcome("SKIP", src.message), src.connector_ids
    base = {"severity": chk["severity"], "platforms": chk["platforms"],
            "query_sha256": cc.osquery_guard.sha256(chk["query"])}
    if src.status == "ERROR":
        return "ERROR", Outcome("ERROR", src.message, base), src.connector_ids
    if chk["fleet_policy_id"] is None:
        why = f" The last push failed: {chk['fleet_sync_error']}" if chk["fleet_sync_error"] else ""
        return "ERROR", Outcome("ERROR", "This check has not been pushed to the bundled Fleet yet; "
                                         "it goes with the next sync, or use Push now." + why, base), \
            src.connector_ids
    rows = cc.host_results(conn, tenant_id, chk, src.connector_ids)
    judged = [r for r in rows if r["result"] in ("PASS", "FAIL")]
    platforms = ", ".join(cc.PLATFORM_LABEL.get(p, p) for p in chk["platforms"])
    if not judged:
        return "ERROR", Outcome("ERROR", f"No {platforms} host has reported a result for this check yet. "
                                         "Fleet runs policies about hourly; results arrive with the next "
                                         "sync after that.", {**base, "hosts_without_result": len(rows)}), \
            src.connector_ids
    bad = [r for r in judged if r["result"] == "FAIL"]
    details = {**base, "hosts_checked": len(judged), "hosts_passing": len(judged) - len(bad),
               "hosts_failing": len(bad), "hosts_without_result": len(rows) - len(judged)}
    if bad:
        names = sorted({r["hostname"] or r["external_id"] for r in bad})
        return "FAIL", Outcome(
            "FAIL", f"{plural(len(bad), 'host')} of {len(judged)} fail “{chk['name']}”: {_names(names)}.",
            details, [ref("host", r["host_id"], r["hostname"] or r["external_id"],
                          connector_id=r["connector_id"], severity=chk["severity"]) for r in bad]), \
            src.connector_ids
    return "PASS", Outcome("PASS", f"All {plural(len(judged), 'host')} checked pass “{chk['name']}”.",
                           details), src.connector_ids


# ── evidence on PASS ────────────────────────────────────────────────────────────────────

def _hours_between(older: str, newer: str) -> float:
    fmt = "%Y-%m-%dT%H:%M:%S"
    return (dt.datetime.strptime(newer[:19], fmt) - dt.datetime.strptime(older[:19], fmt)).total_seconds() / 3600


def _last_evidence_at(conn, tenant_id: str, test_id: str) -> str | None:
    ctev, runs = t("control_test_evidence"), t("control_test_runs")
    return conn.execute(select(func.max(ctev.c.created_at)).select_from(
        ctev.join(runs, and_(runs.c.id == ctev.c.run_id, runs.c.tenant_id == ctev.c.tenant_id)))
        .where(ctev.c.tenant_id == tenant_id, runs.c.test_id == test_id)).scalar()


def _csv(chk: dict, rows: list[dict]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["hostname", "platform", "os_version", "result", "checked_at", "failing_since",
                "check_key", "severity"])
    for r in rows:
        w.writerow([_cell(x) for x in (r["hostname"] or r["external_id"], r["platform"],
                                       r["os_version"], r["result"], r["checked_at"],
                                       r["first_failed_at"] or "", cc.check_key(chk["slug"]),
                                       chk["severity"])])
    return buf.getvalue().encode("utf-8-sig")


def _cell(v) -> str:
    s = "" if v is None else str(v)
    # A cell a spreadsheet would run as a formula is exported as text.
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def write_pass_evidence(conn, tenant_id: str, row: dict, run: dict, prev: dict | None,
                        controls: list[dict], now: str) -> str | None:
    """The evidence id written for this PASS, or None (deduplicated, or it could not be
    written: the run itself always stands)."""
    if prev and prev["result"] == "PASS":
        last = _last_evidence_at(conn, tenant_id, row["id"])
        if last and _hours_between(last, now) < EVIDENCE_EVERY_HOURS:
            return None
    chk = cc.by_test(conn, tenant_id, row["id"])
    if chk is None:
        return None
    rows = cc.host_results(conn, tenant_id, chk, run.get("source_connector_ids") or None)
    data = _csv(chk, rows)
    today = now[:10]
    key = None
    try:
        with conn.begin_nested():
            key, sha, size = storage.save(tenant_id, data, f"{chk['slug']}.csv")
            fid, eid = str(uuid.uuid4()), str(uuid.uuid4())
            conn.execute(insert(t("files")).values(
                id=fid, tenant_id=tenant_id, storage_key=key,
                original_name=f"custom-check-{chk['slug'].replace('_', '-')}-{today}.csv",
                mime_type="text/csv", size_bytes=size, sha256=sha, created_at=now))
            conn.execute(insert(t("evidence")).values(
                id=eid, tenant_id=tenant_id, title=f"Custom check passed: {chk['name']} · {today}"[:300],
                evidence_type="Report", medium="FILE", state="FULFILLED", file_id=fid,
                issued_at=today, valid_until=add_days(today, EVIDENCE_VALID_DAYS),
                notes=(f"Written by the control test “{row['name']}” (run {run['id']}): "
                       f"{run['summary']} Query sha256 {cc.osquery_guard.sha256(chk['query'])}.")[:4000],
                created_by_member_id=None, created_at=now))
            conn.execute(insert(t("control_test_evidence")).values(
                tenant_id=tenant_id, run_id=run["id"], evidence_id=eid, created_at=now))
            for c in controls:
                if c["status"] == "active":
                    conn.execute(pg_insert(t("evidence_controls")).values(
                        tenant_id=tenant_id, evidence_id=eid, control_id=c["id"]).on_conflict_do_nothing())
        return eid
    except Exception as e:  # noqa: BLE001 — evidence is a by-product; the run is recorded anyway
        if key:
            storage.delete(key)
        logger.error(f"control test {row['test_key']}: writing PASS evidence failed for tenant "
                     f"{tenant_id}: {e!r}")
        return None


def is_custom(row: dict) -> bool:
    return cc.is_custom_key(row.get("test_key"))
