"""Runs connectors (#36): lease, call, write, finalise.

    claim()    insert the RUNNING sync row; the partial unique index uq_connector_sync_running
               is the lease, so two runs of one connector cannot overlap (409 to the API).
    execute()  decrypt, build the HTTP client and SyncContext, call the connector with NO
               database transaction open, write what it emitted in short per-batch
               transactions under tenant_scope, then finalise the sync row and the connector.

`execute`, `run_sync` and `run_due` never raise: they run inside the API process (as a
BackgroundTask or the in-process scheduler), and a connector bug must not take it down. The
full error goes to loguru with every credential value redacted; the stored and displayed
message is the connector's own wording, also redacted.

One `activity.log` entry per sync, never per object: the hash chain takes a per-tenant
advisory lock on every insert (db/schema.sql), so per-object entries would serialise the
whole tenant behind a large sync.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import traceback
import uuid
from dataclasses import dataclass, field

import httpx
from sqlalchemy import and_, func, insert, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from api.core import activity, storage
from api.core.config import settings
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import add_days, now_iso
from api.integrations import crypto, registry
from api.integrations.base import ConnectorError, SyncContext, TestResult
from api.integrations.http import IntegrationHttp

#: Tests inject an `httpx.MockTransport` here; None means the real network.
TRANSPORT: httpx.BaseTransport | None = None

BACKOFF_AFTER_FAILURES = 5
MAX_BACKOFF_MINUTES = 7 * 24 * 60
RUNNABLE = ("DRAFT", "ACTIVE", "ERROR")


class SyncConflict(Exception):
    """A sync or test of this connector is already running."""


class NotRunnable(Exception):
    """The connector is disabled, disconnected or has no usable type/credentials."""


@dataclass
class _Stats:
    objects_seen: int = 0
    objects_changed: int = 0
    evidence_created: int = 0
    evidence_updated: int = 0
    hosts_upserted: int = 0
    seen: dict = field(default_factory=dict)      # object_type -> set(external_id)


def _iso(d: dt.datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_ms() -> str:
    """Sync history is ordered by these, and two runs can start in the same second."""
    now = _now_dt()
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _now_dt() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _plus_minutes(minutes: int) -> str:
    return _iso(_now_dt() + dt.timedelta(minutes=minutes))


def canonical_bytes(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False,
                      default=str).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _RedactingLog:
    """`ctx.log`: loguru, bound to the connector, with credential values scrubbed."""

    def __init__(self, row: dict, credentials: dict):
        self._log = logger.bind(connector_id=row["id"], connector_type=row["connector_type"])
        self._creds = credentials
        self._prefix = f"[{row['connector_type']} {row['id'][:8]}] "

    def _emit(self, level: str, msg: str) -> None:
        getattr(self._log, level)(self._prefix + crypto.redact(msg, self._creds))

    def debug(self, msg: str) -> None: self._emit("debug", msg)
    def info(self, msg: str) -> None: self._emit("info", msg)
    def warning(self, msg: str) -> None: self._emit("warning", msg)
    def error(self, msg: str) -> None: self._emit("error", msg)


# ── lease ───────────────────────────────────────────────────────────────────────────────

def recover_stale_leases(conn, connector_id: str | None = None) -> int:
    """RUNNING rows whose lease has passed belong to a process that died mid-sync."""
    cs = t("connector_syncs")
    cond = [cs.c.status == "RUNNING", cs.c.lease_until < now_iso()]
    if connector_id:
        cond.append(cs.c.connector_id == connector_id)
    res = conn.execute(update(cs).where(*cond).values(
        status="FAILED", finished_at=now_iso(),
        summary="interrupted: the process running this sync stopped before it finished"))
    return res.rowcount or 0


def _load(conn, tenant_id: str, connector_id: str) -> dict | None:
    c = t("connectors")
    row = conn.execute(select(c).where(c.c.id == connector_id, c.c.tenant_id == tenant_id)
                       ).mappings().first()
    return dict(row) if row else None


def claim(connector_id: str, tenant_id: str, trigger: str,
          actor_user_id: str | None = None) -> str:
    """Take the lease. Raises `LookupError` (no such connector), `NotRunnable` or
    `SyncConflict`; returns the new sync id."""
    cs = t("connector_syncs")
    sync_id = str(uuid.uuid4())
    try:
        with tenant_scope(tenant_id), engine.begin() as conn:
            row = _load(conn, tenant_id, connector_id)
            if row is None:
                raise LookupError(connector_id)
            if row["status"] not in RUNNABLE:
                raise NotRunnable(f"the connection is {row['status'].lower()}")
            if not row["credentials_ciphertext"] and registry.get_type(row["connector_type"]) \
                    and registry.get_type(row["connector_type"]).credential_fields:
                raise NotRunnable("the connection has no credentials")
            recover_stale_leases(conn, connector_id)
            conn.execute(insert(cs).values(
                id=sync_id, tenant_id=tenant_id, connector_id=connector_id, trigger=trigger,
                status="RUNNING", started_at=_now_ms(), actor_user_id=actor_user_id,
                lease_until=_plus_minutes(settings.integrations_sync_lease_minutes)))
    except IntegrityError as e:
        if getattr(getattr(e, "orig", None), "sqlstate", None) == "23505":
            raise SyncConflict(connector_id) from None
        raise
    return sync_id


# ── context ─────────────────────────────────────────────────────────────────────────────

def make_http(row: dict) -> IntegrationHttp:
    cfg = row.get("config") or {}
    ctype = registry.get_type(row["connector_type"])
    base = row.get("base_url") or (ctype.default_base_url if ctype else None)
    return IntegrationHttp(base, mode=row["mode"], verify_tls=cfg.get("verify_tls", True) is not False,
                           ca_pem=cfg.get("ca_pem"), transport=TRANSPORT)


def _public_row(row: dict) -> dict:
    ctype = registry.get_type(row["connector_type"])
    return {"id": row["id"], "tenant_id": row["tenant_id"], "connector_type": row["connector_type"],
            "name": row["name"], "mode": row["mode"],
            "base_url": row.get("base_url") or (ctype.default_base_url if ctype else None),
            "config": dict(row.get("config") or {})}


def _decrypt(row: dict) -> dict:
    if not row.get("credentials_ciphertext"):
        return {}
    try:
        return crypto.decrypt(row["tenant_id"], row["id"], row["credentials_ciphertext"],
                              row["credentials_key_id"])
    except crypto.CryptoError as e:
        raise ConnectorError("CONFIG", str(e)) from None


# ── writes ──────────────────────────────────────────────────────────────────────────────

def _write_objects(conn, row: dict, items, stats: _Stats, now: str) -> None:
    co = t("connector_objects")
    by_type: dict[str, list] = {}
    for object_type, external_id, display_name, payload in items:
        by_type.setdefault(object_type, []).append((external_id, display_name, payload))
    for object_type, rows in by_type.items():
        ids = [r[0] for r in rows]
        existing = dict(conn.execute(select(co.c.external_id, co.c.content_sha256).where(
            co.c.connector_id == row["id"], co.c.object_type == object_type,
            co.c.external_id.in_(ids))).all())
        for external_id, display_name, payload in rows:
            sha = sha256_hex(canonical_bytes(payload))
            stats.objects_seen += 1
            stats.seen.setdefault(object_type, set()).add(external_id)
            changed = existing.get(external_id) != sha
            if changed:
                stats.objects_changed += 1
            stmt = pg_insert(co).values(
                id=str(uuid.uuid4()), tenant_id=row["tenant_id"], connector_id=row["id"],
                object_type=object_type, external_id=external_id, display_name=display_name,
                payload=payload, content_sha256=sha, first_seen_at=now, last_seen_at=now,
                last_changed_at=now)
            set_ = {"last_seen_at": now, "gone_at": None, "display_name": display_name}
            if changed:
                set_.update(payload=payload, content_sha256=sha, last_changed_at=now)
            conn.execute(stmt.on_conflict_do_update(
                index_elements=["connector_id", "object_type", "external_id"], set_=set_))
            existing[external_id] = sha


def _write_hosts(conn, row: dict, hosts, stats: _Stats, now: str) -> None:
    ih = t("integration_hosts")
    for h in hosts:
        v = h.values
        stmt = pg_insert(ih).values(
            id=str(uuid.uuid4()), tenant_id=row["tenant_id"], connector_id=row["id"],
            source_type=row["connector_type"], external_id=h.external_id,
            first_seen_at=now, last_seen_at=v["last_seen_at"] or now,
            **{k: v[k] for k in ("hostname", "ip_addresses", "host_kind", "os_name", "os_version",
                                 "platform", "agent_name", "agent_version", "status")})
        set_ = {k: stmt.excluded[k] for k in ("hostname", "ip_addresses", "host_kind", "os_name",
                                              "os_version", "platform", "agent_name",
                                              "agent_version", "status", "last_seen_at")}
        conn.execute(stmt.on_conflict_do_update(index_elements=["connector_id", "external_id"],
                                                set_=set_))
        stats.hosts_upserted += 1


def _write_checks(conn, row: dict, checks, ctx: SyncContext, now: str) -> None:
    ih, hc = t("integration_hosts"), t("host_check_results")
    ext = sorted({c.host_external_id for c in checks})
    host_ids = dict(conn.execute(select(ih.c.external_id, ih.c.id).where(
        ih.c.connector_id == row["id"], ih.c.external_id.in_(ext))).all()) if ext else {}
    for c in checks:
        host_id = host_ids.get(c.host_external_id)
        if host_id is None:
            ctx.error("PARSE", f"check {c.check_key} names host {c.host_external_id}, "
                               "which this sync did not report")
            continue
        stmt = pg_insert(hc).values(
            id=str(uuid.uuid4()), tenant_id=row["tenant_id"], host_id=host_id,
            check_key=c.check_key, check_name=c.check_name, category=c.category,
            result=c.result, detail=c.detail, checked_at=now,
            first_failed_at=now if c.result == "FAIL" else None)
        conn.execute(stmt.on_conflict_do_update(
            index_elements=["host_id", "check_key"],
            set_={"check_name": stmt.excluded.check_name, "category": stmt.excluded.category,
                  "result": stmt.excluded.result, "detail": stmt.excluded.detail,
                  "checked_at": stmt.excluded.checked_at,
                  # A host that keeps failing keeps its original first-failed date.
                  "first_failed_at": func.coalesce(
                      hc.c.first_failed_at, stmt.excluded.first_failed_at)
                  if c.result == "FAIL" else None}))


def _write_evidence(conn, row: dict, ctype, item, sync_id: str, now: str,
                    stats: _Stats, saved_keys: list[str]) -> None:
    ev, es, files, snaps = (t("evidence"), t("evidence_sources"), t("files"),
                            t("connector_evidence_snapshots"))
    spec = ctype.evidence_key(item.key) if ctype else None
    title = f"{spec.title if spec else item.key} · {row['name']}"
    freshness = spec.freshness_days if spec else 90
    evidence_type = spec.evidence_type if spec else "Report"
    today = now[:10]
    data = canonical_bytes(item.payload)
    sha = sha256_hex(data)
    tid = row["tenant_id"]

    def _store_file() -> str:
        key, file_sha, size = storage.save(tid, data, f"{item.key}.json")
        saved_keys.append(key)
        fid = str(uuid.uuid4())
        conn.execute(insert(files).values(
            id=fid, tenant_id=tid, storage_key=key,
            original_name=f"{item.key.replace('.', '-')}-{today}.json",
            mime_type="application/json", size_bytes=size, sha256=file_sha, created_at=now))
        return fid

    def _snapshot(evidence_id: str, file_id: str) -> None:
        conn.execute(insert(snaps).values(
            id=str(uuid.uuid4()), tenant_id=tid, evidence_id=evidence_id, connector_id=row["id"],
            sync_id=sync_id, collected_at=_now_ms(), file_id=file_id, content_sha256=sha,
            summary=item.summary))

    source = conn.execute(select(es.c.evidence_id).where(
        es.c.connector_id == row["id"], es.c.evidence_key == item.key)).first()
    if source is None:
        file_id = _store_file()
        evidence_id = str(uuid.uuid4())
        conn.execute(insert(ev).values(
            id=evidence_id, tenant_id=tid, title=title, evidence_type=evidence_type,
            medium="FILE", state="FULFILLED", file_id=file_id, issued_at=today,
            valid_until=add_days(today, freshness), created_by_member_id=None, created_at=now))
        conn.execute(insert(es).values(
            evidence_id=evidence_id, tenant_id=tid, source_type="CONNECTOR",
            connector_id=row["id"], connector_type=row["connector_type"],
            source_label=row["name"], evidence_key=item.key, source_ref=item.source_ref,
            first_collected_at=now, last_collected_at=now))
        _snapshot(evidence_id, file_id)
        stats.evidence_created += 1
        return

    evidence_id = source[0]
    current_sha = conn.execute(select(files.c.sha256).select_from(
        ev.join(files, and_(ev.c.file_id == files.c.id, ev.c.tenant_id == files.c.tenant_id)))
        .where(ev.c.id == evidence_id)).scalar()
    # Re-collected unchanged content is re-verified today, so its dates move even though no
    # new file or snapshot is written; otherwise a setting nobody changes would go stale
    # while syncs keep confirming it.
    values = {"issued_at": today, "valid_until": add_days(today, freshness), "title": title}
    if current_sha != sha:
        values["file_id"] = _store_file()
        _snapshot(evidence_id, values["file_id"])
        stats.evidence_updated += 1
    conn.execute(update(ev).where(ev.c.id == evidence_id, ev.c.tenant_id == tid).values(**values))
    conn.execute(update(es).where(es.c.evidence_id == evidence_id).values(
        last_collected_at=now, source_label=row["name"],
        source_ref=item.source_ref, connector_type=row["connector_type"]))


def _flush(ctx: SyncContext, row: dict, sync_id: str, stats: _Stats) -> None:
    if not (ctx.objects or ctx.hosts or ctx.checks):
        return
    now = now_iso()
    objects, hosts, checks = ctx.objects, ctx.hosts, ctx.checks
    ctx.objects, ctx.hosts, ctx.checks = [], [], []
    with tenant_scope(row["tenant_id"]), engine.begin() as conn:
        _write_objects(conn, row, objects, stats, now)
        _write_hosts(conn, row, hosts, stats, now)
        _write_checks(conn, row, checks, ctx, now)
        conn.execute(update(t("connector_syncs")).where(t("connector_syncs").c.id == sync_id)
                     .values(lease_until=_plus_minutes(settings.integrations_sync_lease_minutes)))


def _write_evidence_batch(ctx: SyncContext, row: dict, sync_id: str, stats: _Stats) -> None:
    if not ctx.evidence:
        return
    ctype = registry.get_type(row["connector_type"])
    now = now_iso()
    saved: list[str] = []
    try:
        with tenant_scope(row["tenant_id"]), engine.begin() as conn:
            for item in ctx.evidence:
                _write_evidence(conn, row, ctype, item, sync_id, now, stats, saved)
    except Exception:
        for key in saved:            # the rows rolled back; do not leave their bytes behind
            storage.delete(key)
        raise
    ctx.evidence = []


def _mark_gone(row: dict, stats: _Stats) -> None:
    if not stats.seen:
        return
    co = t("connector_objects")
    now = now_iso()
    with tenant_scope(row["tenant_id"]), engine.begin() as conn:
        for object_type, ids in stats.seen.items():
            conn.execute(update(co).where(
                co.c.connector_id == row["id"], co.c.object_type == object_type,
                co.c.gone_at.is_(None), co.c.external_id.not_in(sorted(ids))).values(gone_at=now))


# ── run ─────────────────────────────────────────────────────────────────────────────────

def _backoff_minutes(interval: int, failures: int) -> int:
    if failures < BACKOFF_AFTER_FAILURES:
        return interval
    return min(interval * 2 ** (failures - BACKOFF_AFTER_FAILURES + 1), MAX_BACKOFF_MINUTES)


def _summary_text(stats: _Stats, errors: int) -> str:
    parts = [f"{stats.objects_seen} objects ({stats.objects_changed} changed)",
             f"{stats.evidence_created} evidence created, {stats.evidence_updated} updated"]
    if stats.hosts_upserted:
        parts.append(f"{stats.hosts_upserted} hosts")
    if errors:
        parts.append(f"{errors} error{'s' if errors != 1 else ''}")
    return "; ".join(parts)


def execute(sync_id: str, tenant_id: str) -> dict:
    """Run a claimed sync or test to the end. Never raises. Returns the finished sync's
    status, summary and (for a test) the result message."""
    cs = t("connector_syncs")
    stats = _Stats()
    credentials: dict = {}
    fatal: ConnectorError | None = None
    result: TestResult | None = None
    ctx: SyncContext | None = None
    row: dict | None = None
    trigger = "SCHEDULED"
    try:
        with tenant_scope(tenant_id), engine.begin() as conn:
            srow = conn.execute(select(cs).where(cs.c.id == sync_id)).mappings().first()
            if srow is None:
                return {"status": "FAILED", "summary": "sync not found"}
            trigger = srow["trigger"]
            row = _load(conn, tenant_id, srow["connector_id"])
        if row is None:
            return {"status": "FAILED", "summary": "connector not found"}
        cls = registry.connector_class(row["connector_type"])
        if cls is None:
            raise ConnectorError("CONFIG", f"connector type {row['connector_type']} is not "
                                           "installed on this server")
        credentials = _decrypt(row)
        http = make_http(row)
        ctx = SyncContext(connector=_public_row(row), credentials=credentials, http=http,
                          log=_RedactingLog(row, credentials),
                          flush=lambda c: _flush(c, row, sync_id, stats))
        try:
            connector = cls()
            if trigger == "TEST":
                result = connector.test(ctx)
            else:
                connector.sync(ctx)
        finally:
            http.close()
        if trigger != "TEST":
            _flush(ctx, row, sync_id, stats)
            _write_evidence_batch(ctx, row, sync_id, stats)
            _mark_gone(row, stats)
    except ConnectorError as e:
        fatal = e
    except Exception as e:  # noqa: BLE001 — a connector bug must not escape into the API
        tb = crypto.redact("".join(traceback.format_exception(e)), credentials)
        logger.error(f"connector sync {sync_id} crashed: {crypto.redact(repr(e), credentials)}\n{tb}")
        fatal = ConnectorError("INTERNAL", "unexpected error while syncing — see the server log")
    try:
        return _finalise(sync_id, tenant_id, row, trigger, ctx, stats, fatal, result, credentials)
    except Exception as e:  # noqa: BLE001
        logger.error(f"could not finalise connector sync {sync_id}: "
                     f"{crypto.redact(repr(e), credentials)}")
        return {"status": "FAILED", "summary": "could not record the result"}


def _finalise(sync_id, tenant_id, row, trigger, ctx, stats, fatal, result, credentials) -> dict:
    cs, ce, c = t("connector_syncs"), t("connector_sync_errors"), t("connectors")
    errors = list(ctx.errors) if ctx else []
    if result is not None and not result.ok:
        fatal = fatal or ConnectorError("CONFIG", result.message)
    now = now_iso()
    if fatal:
        status = "FAILED"
    elif errors:
        status = "PARTIAL"
    else:
        status = "SUCCEEDED"
    if trigger == "TEST":
        summary = (result.message if result else None) or (fatal.message if fatal else "ok")
    else:
        summary = _summary_text(stats, len(errors) + (1 if fatal else 0))
        if fatal:
            summary = f"{fatal.message} — {summary}"
    summary = crypto.redact(summary, credentials)
    all_errors = errors + ([fatal] if fatal else [])
    stamp = _now_ms()

    with tenant_scope(tenant_id), engine.begin() as conn:
        connector_id = row["id"] if row else conn.execute(
            select(cs.c.connector_id).where(cs.c.id == sync_id)).scalar()
        for err in all_errors:
            conn.execute(insert(ce).values(
                id=str(uuid.uuid4()), tenant_id=tenant_id, connector_id=connector_id,
                sync_id=sync_id, occurred_at=stamp, kind=err.kind, http_status=err.http_status,
                endpoint=(err.endpoint or None) and err.endpoint[:300],
                message=crypto.redact(err.message, credentials)[:2000]))
        conn.execute(update(cs).where(cs.c.id == sync_id).values(
            status=status, finished_at=stamp, lease_until=None, summary=summary[:2000],
            error_count=len(all_errors), objects_seen=stats.objects_seen,
            objects_changed=stats.objects_changed, evidence_created=stats.evidence_created,
            evidence_updated=stats.evidence_updated, hosts_upserted=stats.hosts_upserted))
        cur = _load(conn, tenant_id, connector_id) if connector_id else None
        if cur is not None:
            vals: dict = {}
            if fatal:
                vals.update(last_error=crypto.redact(fatal.message, credentials)[:1000],
                            last_error_at=now)
            if trigger == "TEST":
                if not fatal and cur["status"] in ("DRAFT", "ERROR"):
                    vals.update(status="ACTIVE", next_sync_at=cur["next_sync_at"] or now)
            else:
                vals["last_sync_at"] = now
                if fatal:
                    failures = cur["consecutive_failures"] + 1
                    vals["consecutive_failures"] = failures
                    vals["next_sync_at"] = _plus_minutes(
                        _backoff_minutes(cur["sync_interval_minutes"], failures))
                    if failures >= BACKOFF_AFTER_FAILURES and cur["status"] in ("ACTIVE", "DRAFT"):
                        vals["status"] = "ERROR"
                else:
                    vals.update(last_success_at=now, consecutive_failures=0,
                                next_sync_at=_plus_minutes(cur["sync_interval_minutes"]))
                    if cur["status"] in ("DRAFT", "ERROR"):
                        vals["status"] = "ACTIVE"
                    if not errors:
                        vals["last_error"] = None
            # Rotation: a credential still under a retired key moves to the current one the
            # first time it is used successfully.
            if not fatal and credentials and cur["credentials_ciphertext"] \
                    and crypto.needs_rewrap(cur["credentials_key_id"]):
                ct, kid = crypto.encrypt(tenant_id, connector_id, credentials)
                vals.update(credentials_ciphertext=ct, credentials_key_id=kid)
            if vals:
                conn.execute(update(c).where(c.c.id == connector_id).values(**vals))

    if fatal and trigger != "TEST":
        logger.warning(f"connector {connector_id} sync {sync_id} failed: {fatal.kind} "
                       f"{crypto.redact(fatal.message, credentials)}")
    if row is not None and trigger != "TEST":
        actor = None
        with tenant_scope(tenant_id), engine.connect() as conn:
            actor = conn.execute(select(cs.c.actor_user_id).where(cs.c.id == sync_id)).scalar()
        activity.log(tenant_id=tenant_id, actor_user_id=actor, action="connector.synced",
                     entity_type="connector", entity_id=row["id"],
                     detail={"sync_id": sync_id, "trigger": trigger, "status": status,
                             "evidence_created": stats.evidence_created,
                             "evidence_updated": stats.evidence_updated,
                             "objects_seen": stats.objects_seen,
                             "errors": len(all_errors)})
    out = {"sync_id": sync_id, "status": status, "summary": summary}
    if trigger == "TEST":
        out.update(ok=not fatal, message=summary,
                   details=(result.details if result and not fatal else {}),
                   error_kind=fatal.kind if fatal else None)
    return out


def run_sync(connector_id: str, tenant_id: str, trigger: str = "SCHEDULED",
             actor_user_id: str | None = None) -> dict | None:
    """Claim and execute. Never raises; None when the lease could not be taken."""
    try:
        sync_id = claim(connector_id, tenant_id, trigger, actor_user_id)
    except (SyncConflict, NotRunnable, LookupError):
        return None
    except Exception as e:  # noqa: BLE001
        logger.error(f"could not start a sync of connector {connector_id}: {e!r}")
        return None
    return execute(sync_id, tenant_id)


def due_connector_ids(conn, tenant_id: str) -> list[str]:
    c = t("connectors")
    now = now_iso()
    return list(conn.execute(select(c.c.id).where(
        c.c.tenant_id == tenant_id, c.c.status.in_(("ACTIVE", "ERROR")), c.c.auto_sync.is_(True),
        (c.c.next_sync_at.is_(None)) | (c.c.next_sync_at <= now))
        .order_by(c.c.next_sync_at.nulls_first(), c.c.id)).scalars())


def run_due() -> dict:
    """Scheduler entry point: every tenant, in its own scope, sequentially. Never raises."""
    out = {"tenants": 0, "recovered": 0, "synced": 0}
    try:
        with engine.connect() as conn:
            tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    except Exception as e:  # noqa: BLE001
        logger.error(f"integrations scheduler could not list tenants: {e!r}")
        return out
    for tid in tenant_ids:
        out["tenants"] += 1
        try:
            with tenant_scope(tid), engine.begin() as conn:
                out["recovered"] += recover_stale_leases(conn)
                due = due_connector_ids(conn, tid)
        except Exception as e:  # noqa: BLE001
            logger.error(f"integrations scheduler failed for tenant {tid}: {e!r}")
            continue
        for cid in due:
            if run_sync(cid, tid, "SCHEDULED") is not None:
                out["synced"] += 1
    return out
