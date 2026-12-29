"""Integrations (#36): connect tools, test and sync them, read what they collected.

No response from this router ever carries a credential. A connector row is serialised only by
`_public`, which reports `credentials_set` and a four-character `credentials_hint`; the
ciphertext columns never leave the database layer.

Writes are an admin act (connectors.add/edit/delete; Editors and Viewers get view only).
Collected evidence stays governed by evidence.view.
"""

from __future__ import annotations

import csv
import io
import uuid
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import FileResponse, Response
from pydantic import Field as PField
from sqlalchemy import and_, delete as sqldelete, func, insert, select, update
from sqlalchemy.exc import IntegrityError

from api.core import activity, storage
from api.core.auth import Principal
from api.core.database import engine, get_conn, t
from api.core.permissions import require
from api.core.util import StrictModel, evidence_status, now_iso, today_iso
from api.domain import host_kinds
from api.integrations import crypto, engine as sync_engine, registry
from api.integrations.base import ConnectorError
from api.integrations.http import check_target, tls_verify
from api.rendering.filenames import attachment

router = APIRouter(prefix="/connectors", tags=["integrations"])

_KEY_MISSING = ("Integrations are not configured on this server: set INTEGRATIONS_SECRET_KEY "
                "(openssl rand -base64 32) in the API environment and restart.")
_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value) -> str:
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text.startswith(_CSV_PREFIXES) else text


def _is_unique_violation(e: IntegrityError) -> bool:
    return getattr(getattr(e, "orig", None), "sqlstate", None) == "23505"


def _own(conn, tenant_id: str, connector_id: str) -> dict:
    c = t("connectors")
    row = conn.execute(select(c).where(c.c.id == connector_id, c.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "connection not found")
    return dict(row)


def _type_or_400(key: str, tenant_id: str):
    ctype = registry.get_type(key)
    if ctype is None or not registry.is_offered(ctype, tenant_id):
        raise HTTPException(400, f"unknown or unavailable connector type {key!r}")
    return ctype


_PUBLIC_COLUMNS = ("id", "connector_type", "name", "mode", "base_url", "status", "auto_sync",
                   "sync_interval_minutes", "next_sync_at", "last_sync_at", "last_success_at",
                   "last_error_at", "last_error", "consecutive_failures", "created_by_user_id",
                   "disconnected_at", "created_at", "updated_at", "credentials_hint")


def _public(row: dict, *, last_sync: dict | None = None, running: bool = False) -> dict:
    ctype = registry.get_type(row["connector_type"])
    cfg = dict(row.get("config") or {})
    out: dict[str, Any] = {k: row.get(k) for k in _PUBLIC_COLUMNS}
    out.update(
        type_display_name=ctype.display_name if ctype else row["connector_type"],
        type_category=ctype.category if ctype else None,
        type_installed=ctype is not None,
        base_url=row.get("base_url") or (ctype.default_base_url if ctype else None),
        config={k: v for k, v in cfg.items() if k not in ("verify_tls", "ca_pem")},
        verify_tls=cfg.get("verify_tls", True) is not False,
        ca_pem=cfg.get("ca_pem") or None,
        credentials_set=bool(row.get("credentials_ciphertext")),
        running=running,
        last_sync=last_sync,
    )
    return out


def _last_syncs(conn, tenant_id: str, ids: list[str]) -> tuple[dict, set]:
    if not ids:
        return {}, set()
    cs = t("connector_syncs")
    latest = conn.execute(
        select(cs.c.connector_id, cs.c.id, cs.c.status, cs.c.trigger, cs.c.started_at,
               cs.c.finished_at, cs.c.summary)
        .where(cs.c.tenant_id == tenant_id, cs.c.connector_id.in_(ids), cs.c.trigger != "TEST")
        .distinct(cs.c.connector_id).order_by(cs.c.connector_id, cs.c.started_at.desc(),
                                              cs.c.id.desc())).mappings().all()
    running = set(conn.execute(select(cs.c.connector_id).where(
        cs.c.tenant_id == tenant_id, cs.c.connector_id.in_(ids),
        cs.c.status == "RUNNING")).scalars())
    return {r["connector_id"]: {k: r[k] for k in r.keys() if k != "connector_id"}
            for r in latest}, running


# ── field validation (driven by the type's declared fields) ─────────────────────────────

def _coerce(field, value):
    if field.type == "checkbox":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if field.type == "number":
        if value in (None, ""):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            raise HTTPException(400, f"{field.label} must be a number")
    if value is None:
        return None
    if not isinstance(value, (str, int, float)):
        raise HTTPException(400, f"{field.label} must be text")
    value = str(value).strip()
    if field.type == "select" and value and field.options \
            and value not in {v for v, _ in field.options}:
        raise HTTPException(400, f"{field.label}: {value!r} is not one of the options")
    return value


def _clean_config(ctype, incoming: dict, existing: dict | None = None) -> dict:
    declared = {f.name: f for f in ctype.config_fields}
    unknown = sorted(set(incoming) - set(declared))
    if unknown:
        raise HTTPException(400, f"unknown settings for {ctype.display_name}: {', '.join(unknown)}")
    out = {k: v for k, v in (existing or {}).items() if k in declared}
    for f in ctype.config_fields:
        if f.name in incoming:
            out[f.name] = _coerce(f, incoming[f.name])
        elif f.name not in out and f.default is not None:
            out[f.name] = f.default
    return out


def _clean_credentials(ctype, incoming: dict[str, str], existing: dict | None) -> dict:
    """Merge. An omitted or blank field keeps the stored value; that is how "leave blank to
    keep" works without the stored secret ever being sent to the browser."""
    declared = {f.name: f for f in ctype.credential_fields}
    unknown = sorted(set(incoming) - set(declared))
    if unknown:
        raise HTTPException(400, f"unknown credentials for {ctype.display_name}: {', '.join(unknown)}")
    out = dict(existing or {})
    for name, value in incoming.items():
        value = (value or "").strip() if declared[name].type != "textarea" else (value or "")
        if value.strip():
            out[name] = value.strip() if declared[name].type != "textarea" else value.strip() + "\n"
    return {k: v for k, v in out.items() if k in declared}


def _check_required(ctype, config: dict, credentials: dict, *, creating: bool) -> None:
    missing = [f.label for f in ctype.config_fields
               if f.required and config.get(f.name) in (None, "")]
    missing += [f.label for f in ctype.credential_fields
                if f.required and not credentials.get(f.name)]
    errs = [f"{m} is required" for m in missing]
    cls = registry.connector_class(ctype.key)
    if cls is not None and not errs:
        errs = cls().validate(config=config, credentials=credentials, creating=creating)
    if errs:
        raise HTTPException(400, "; ".join(errs))


def _check_url(base_url: str | None, mode: str) -> None:
    if not base_url:
        return
    try:
        check_target(base_url, mode=mode)
    except ConnectorError as e:
        raise HTTPException(400, e.message)


def _check_tls(verify: bool, ca_pem: str | None) -> None:
    try:
        tls_verify(verify, ca_pem)
    except ConnectorError as e:
        raise HTTPException(400, e.message)


def _interval(ctype, minutes: int | None) -> int:
    value = ctype.default_interval_minutes if minutes is None else minutes
    floor = max(15, ctype.min_interval_minutes)
    if value < floor:
        raise HTTPException(400, f"{ctype.display_name} can sync at most every {floor} minutes")
    return value


# ── types ───────────────────────────────────────────────────────────────────────────────

@router.get("/types")
def list_types(include_unavailable: bool = Query(False),
               user: Principal = Depends(require("connectors", "view"))):
    out = []
    for ctype in registry.all_types():
        offered = registry.is_offered(ctype, user.tenant_id)
        if not offered and not include_unavailable:
            continue
        out.append({**ctype.public(), "available": offered,
                    "bundled_available": offered and registry.bundled_offered(ctype, user.tenant_id)})
    return out


# ── collected evidence history (evidence.view governs; declared before /{connector_id}) ──

def _collected(conn, tenant_id: str, evidence_id: str) -> dict:
    es = t("evidence_sources")
    row = conn.execute(select(es).where(es.c.evidence_id == evidence_id,
                                        es.c.tenant_id == tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "no collected history for that evidence")
    return dict(row)


@router.get("/evidence/{evidence_id}/snapshots")
def evidence_snapshots(evidence_id: str, user: Principal = Depends(require("evidence", "view")),
                       conn=Depends(get_conn)):
    source = _collected(conn, user.tenant_id, evidence_id)
    s, files, ev = t("connector_evidence_snapshots"), t("files"), t("evidence")
    current = conn.execute(select(ev.c.file_id).where(
        ev.c.id == evidence_id, ev.c.tenant_id == user.tenant_id)).scalar()
    rows = conn.execute(
        select(s.c.id, s.c.collected_at, s.c.content_sha256, s.c.summary, s.c.sync_id,
               s.c.file_id, files.c.size_bytes, files.c.original_name)
        .select_from(s.join(files, and_(files.c.id == s.c.file_id,
                                        files.c.tenant_id == s.c.tenant_id)))
        .where(s.c.evidence_id == evidence_id, s.c.tenant_id == user.tenant_id)
        .order_by(s.c.collected_at.desc(), s.c.id.desc())).mappings().all()
    return {"source": {k: source[k] for k in ("source_type", "connector_id", "connector_type",
                                              "source_label", "evidence_key", "source_ref",
                                              "first_collected_at", "last_collected_at")},
            "snapshots": [{**{k: r[k] for k in r.keys() if k != "file_id"},
                           "is_current": r["file_id"] == current} for r in rows]}


@router.get("/evidence/{evidence_id}/snapshots/{snapshot_id}/file")
def evidence_snapshot_file(evidence_id: str, snapshot_id: str,
                           user: Principal = Depends(require("evidence", "view")),
                           conn=Depends(get_conn)):
    s, files = t("connector_evidence_snapshots"), t("files")
    row = conn.execute(
        select(files.c.storage_key, files.c.original_name)
        .select_from(s.join(files, and_(files.c.id == s.c.file_id,
                                        files.c.tenant_id == s.c.tenant_id)))
        .where(s.c.id == snapshot_id, s.c.evidence_id == evidence_id,
               s.c.tenant_id == user.tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "snapshot not found")
    path = storage.path_for(row["storage_key"])
    if not path.exists():
        raise HTTPException(410, "file missing from vault")
    return FileResponse(path, media_type="application/json",
                        headers={"Content-Disposition": attachment(row["original_name"])})


# ── connections ─────────────────────────────────────────────────────────────────────────

@router.get("")
def list_connectors(user: Principal = Depends(require("connectors", "view")),
                    conn=Depends(get_conn)):
    c = t("connectors")
    rows = [dict(r) for r in conn.execute(select(c).where(c.c.tenant_id == user.tenant_id)
                                          .order_by(c.c.name)).mappings()]
    last, running = _last_syncs(conn, user.tenant_id, [r["id"] for r in rows])
    return [_public(r, last_sync=last.get(r["id"]), running=r["id"] in running) for r in rows]


@router.get("/{connector_id}")
def get_connector(connector_id: str, user: Principal = Depends(require("connectors", "view")),
                  conn=Depends(get_conn)):
    row = _own(conn, user.tenant_id, connector_id)
    last, running = _last_syncs(conn, user.tenant_id, [connector_id])
    es = t("evidence_sources")
    n_evidence = conn.execute(select(func.count()).select_from(es).where(
        es.c.connector_id == connector_id, es.c.tenant_id == user.tenant_id)).scalar()
    return {**_public(row, last_sync=last.get(connector_id), running=connector_id in running),
            "evidence_count": n_evidence}


class ConnectorIn(StrictModel):
    connector_type: str
    name: str = PField(min_length=1, max_length=120)
    mode: str | None = None
    base_url: str | None = None
    config: dict[str, Any] = {}
    credentials: dict[str, str] = {}
    auto_sync: bool = True
    sync_interval_minutes: int | None = None
    verify_tls: bool = True
    ca_pem: str | None = None


@router.post("", status_code=201)
def create_connector(body: ConnectorIn, user: Principal = Depends(require("connectors", "add"))):
    ctype = _type_or_400(body.connector_type, user.tenant_id)
    mode = body.mode or ctype.modes[0]
    if mode not in ctype.modes:
        raise HTTPException(400, f"{ctype.display_name} supports {', '.join(ctype.modes)} mode only")
    if mode == "BUNDLED":                                           # [1.4.0 #56]
        if ctype.bundled_setup_path:
            raise HTTPException(400, f"the bundled {ctype.display_name} is enabled with its own "
                                     "pairing step, not this form")
        if not registry.bundled_offered(ctype, user.tenant_id):
            raise HTTPException(400, f"the bundled {ctype.display_name} is not available to "
                                     "this organisation")
    base_url = (body.base_url or "").strip() or None
    if base_url is None and ctype.base_url_required:
        raise HTTPException(400, "Base URL is required")
    if base_url and base_url.rstrip("/") == (ctype.default_base_url or "").rstrip("/"):
        base_url = None
    _check_url(base_url or ctype.default_base_url, mode)
    _check_tls(body.verify_tls, body.ca_pem)
    config = _clean_config(ctype, body.config)
    credentials = _clean_credentials(ctype, body.credentials, None)
    _check_required(ctype, config, credentials, creating=True)
    interval = _interval(ctype, body.sync_interval_minutes)
    if not body.verify_tls:
        config["verify_tls"] = False
    if body.ca_pem and body.ca_pem.strip():
        config["ca_pem"] = body.ca_pem.strip() + "\n"

    cid = str(uuid.uuid4())
    ciphertext = key_id = hint = None
    if credentials:
        if crypto.key_problem():
            raise HTTPException(409, _KEY_MISSING)
        ciphertext, key_id = crypto.encrypt(user.tenant_id, cid, credentials)
        hint = crypto.hint(credentials, ctype.secret_field_names)
    c = t("connectors")
    try:
        with engine.begin() as conn:
            conn.execute(insert(c).values(
                id=cid, tenant_id=user.tenant_id, connector_type=ctype.key,
                name=body.name.strip(), mode=mode, base_url=base_url, config=config,
                credentials_ciphertext=ciphertext, credentials_key_id=key_id,
                credentials_hint=hint, status="DRAFT", auto_sync=body.auto_sync,
                sync_interval_minutes=interval, created_by_user_id=user.user_id))
            row = _own(conn, user.tenant_id, cid)
    except IntegrityError as e:
        if _is_unique_violation(e):
            raise HTTPException(409, f"a {ctype.display_name} connection named "
                                     f"{body.name.strip()!r} already exists")
        raise
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="connector.created",
                 entity_type="connector", entity_id=cid,
                 detail={"connector_type": ctype.key, "name": body.name.strip(), "mode": mode})
    return _public(row)


class ConnectorPatch(StrictModel):
    name: str | None = PField(None, min_length=1, max_length=120)
    base_url: str | None = None
    config: dict[str, Any] | None = None
    credentials: dict[str, str] | None = None
    auto_sync: bool | None = None
    sync_interval_minutes: int | None = None
    enabled: bool | None = None
    verify_tls: bool | None = None
    ca_pem: str | None = None


@router.patch("/{connector_id}")
def update_connector(connector_id: str, body: ConnectorPatch,
                     user: Principal = Depends(require("connectors", "edit"))):
    sent = body.model_dump(exclude_unset=True)
    c = t("connectors")
    with engine.begin() as conn:
        row = _own(conn, user.tenant_id, connector_id)
        ctype = registry.get_type(row["connector_type"])
        if ctype is None:
            raise HTTPException(409, "this connector type is not installed on this server")
        vals: dict[str, Any] = {}
        changed: list[str] = []
        old_cfg = dict(row["config"] or {})
        reconnecting = row["status"] == "DISCONNECTED"
        if reconnecting and not (body.credentials and any((v or "").strip()
                                                          for v in body.credentials.values())):
            raise HTTPException(409, "this connection is disconnected — enter its credentials "
                                     "again to reconnect it")
        if "name" in sent and body.name is not None:
            vals["name"] = body.name.strip()
        if "base_url" in sent:
            base_url = (body.base_url or "").strip() or None
            if base_url and base_url.rstrip("/") == (ctype.default_base_url or "").rstrip("/"):
                base_url = None
            if base_url is None and ctype.base_url_required:
                raise HTTPException(400, "Base URL is required")
            _check_url(base_url or ctype.default_base_url, row["mode"])
            vals["base_url"] = base_url
        config = _clean_config(ctype, body.config or {}, old_cfg)
        verify = old_cfg.get("verify_tls", True) is not False
        ca_pem = old_cfg.get("ca_pem")
        if "verify_tls" in sent and body.verify_tls is not None:
            verify = body.verify_tls
        if "ca_pem" in sent:
            ca_pem = (body.ca_pem or "").strip() + "\n" if (body.ca_pem or "").strip() else None
        _check_tls(verify, ca_pem)
        if not verify:
            config["verify_tls"] = False
        if ca_pem:
            config["ca_pem"] = ca_pem
        if config != old_cfg:
            vals["config"] = config
            changed.append("config")

        creds_sent = bool(body.credentials) and any((v or "").strip()
                                                    for v in body.credentials.values())
        existing: dict = {}
        if row["credentials_ciphertext"] and creds_sent:
            try:
                existing = crypto.decrypt(row["tenant_id"], row["id"],
                                          row["credentials_ciphertext"], row["credentials_key_id"])
            except crypto.CryptoError:
                existing = {}         # unreadable: the admin is replacing it anyway
        credentials = _clean_credentials(ctype, body.credentials or {}, existing)
        if creds_sent or "config" in vals:
            # Without new secrets, check the config against what is already stored.
            effective = credentials if creds_sent else (
                _stored_presence(row, ctype) if row["credentials_ciphertext"] else {})
            _check_required(ctype, config, effective, creating=False)
        if creds_sent:
            if crypto.key_problem():
                raise HTTPException(409, _KEY_MISSING)
            ct, kid = crypto.encrypt(row["tenant_id"], row["id"], credentials)
            vals.update(credentials_ciphertext=ct, credentials_key_id=kid,
                        credentials_hint=crypto.hint(credentials, ctype.secret_field_names))
            changed.append("credentials")
            if reconnecting:
                vals.update(status="DRAFT", disconnected_at=None, consecutive_failures=0)
        if "auto_sync" in sent and body.auto_sync is not None:
            vals["auto_sync"] = body.auto_sync
        if "sync_interval_minutes" in sent and body.sync_interval_minutes is not None:
            vals["sync_interval_minutes"] = _interval(ctype, body.sync_interval_minutes)
        if "enabled" in sent and body.enabled is not None and not reconnecting:
            if body.enabled and row["status"] == "DISABLED":
                vals.update(status="ACTIVE", consecutive_failures=0, next_sync_at=now_iso())
            elif not body.enabled and row["status"] != "DISABLED":
                vals["status"] = "DISABLED"
        for k in vals:
            if k not in ("config", "credentials_ciphertext", "credentials_key_id",
                         "credentials_hint") and k not in changed:
                changed.append(k)
        if vals:
            try:
                conn.execute(update(c).where(c.c.id == connector_id,
                                             c.c.tenant_id == user.tenant_id).values(**vals))
            except IntegrityError as e:
                if _is_unique_violation(e):
                    raise HTTPException(409, "another connection of this type has that name")
                raise
        row = _own(conn, user.tenant_id, connector_id)
    if changed:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="connector.updated", entity_type="connector", entity_id=connector_id,
                     detail={"fields": sorted(set(changed))})
    return _public(row)


def _stored_presence(row: dict, ctype) -> dict:
    """Stand-ins for stored secrets so required-field checks pass without decrypting them."""
    try:
        stored = crypto.decrypt(row["tenant_id"], row["id"], row["credentials_ciphertext"],
                                row["credentials_key_id"])
    except crypto.CryptoError:
        return {}
    return {k: "stored" for k, v in stored.items() if v}


@router.post("/{connector_id}/test")
def test_connector(connector_id: str, user: Principal = Depends(require("connectors", "edit"))):
    """Live: calls the tool now, with no database transaction open while it waits."""
    with engine.connect() as conn:
        _own(conn, user.tenant_id, connector_id)
    try:
        sync_id = sync_engine.claim(connector_id, user.tenant_id, "TEST", user.user_id)
    except sync_engine.SyncConflict:
        raise HTTPException(409, "a sync of this connection is running — try again when it finishes")
    except sync_engine.NotRunnable as e:
        raise HTTPException(409, f"cannot test: {e}")
    except LookupError:
        raise HTTPException(404, "connection not found")
    result = sync_engine.execute(sync_id, user.tenant_id)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="connector.tested",
                 entity_type="connector", entity_id=connector_id,
                 detail={"ok": bool(result.get("ok")), "sync_id": sync_id})
    return {"ok": bool(result.get("ok")), "message": result.get("message"),
            "error_kind": result.get("error_kind"), "details": result.get("details") or {},
            "sync_id": sync_id}


@router.post("/{connector_id}/sync", status_code=202)
def sync_connector(connector_id: str, background: BackgroundTasks,
                   user: Principal = Depends(require("connectors", "edit"))):
    """Starts a sync in the background (works with SCHEDULER_ENABLED=false too)."""
    with engine.connect() as conn:
        _own(conn, user.tenant_id, connector_id)
    try:
        sync_id = sync_engine.claim(connector_id, user.tenant_id, "MANUAL", user.user_id)
    except sync_engine.SyncConflict:
        raise HTTPException(409, "a sync of this connection is already running")
    except sync_engine.NotRunnable as e:
        raise HTTPException(409, f"cannot sync: {e}")
    except LookupError:
        raise HTTPException(404, "connection not found")
    background.add_task(sync_engine.execute, sync_id, user.tenant_id)
    return {"sync_id": sync_id, "status": "RUNNING"}


@router.delete("/{connector_id}")
def delete_connector(connector_id: str, hard: bool = Query(False),
                     user: Principal = Depends(require("connectors", "delete"))):
    """Disconnect: wipe the credentials, stop syncing, keep every artifact and all history.
    `?hard=true` removes the connection entirely, only if it never produced evidence."""
    c, cs, es = t("connectors"), t("connector_syncs"), t("evidence_sources")
    with engine.begin() as conn:
        row = _own(conn, user.tenant_id, connector_id)
        if conn.execute(select(cs.c.id).where(cs.c.connector_id == connector_id,
                                              cs.c.status == "RUNNING")).first():
            raise HTTPException(409, "a sync of this connection is running — try again when it finishes")
        if hard:
            produced = conn.execute(select(func.count()).select_from(es).where(
                es.c.connector_id == connector_id, es.c.tenant_id == user.tenant_id)).scalar()
            if produced:
                raise HTTPException(409, f"this connection produced {produced} piece(s) of "
                                         "evidence, so it can only be disconnected")
            conn.execute(sqldelete(c).where(c.c.id == connector_id,
                                            c.c.tenant_id == user.tenant_id))
        else:
            conn.execute(update(c).where(c.c.id == connector_id, c.c.tenant_id == user.tenant_id)
                         .values(status="DISCONNECTED", credentials_ciphertext=None,
                                 credentials_key_id=None, credentials_hint=None,
                                 next_sync_at=None, disconnected_at=now_iso()))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="connector.deleted" if hard else "connector.disconnected",
                 entity_type="connector", entity_id=connector_id,
                 detail={"name": row["name"], "connector_type": row["connector_type"]})
    return {"ok": True, "deleted": hard}


# ── history ─────────────────────────────────────────────────────────────────────────────

_SYNC_COLUMNS = ("id", "trigger", "status", "started_at", "finished_at", "actor_user_id",
                 "objects_seen", "objects_changed", "evidence_created", "evidence_updated",
                 "hosts_upserted", "error_count", "summary")


def _syncs(conn, tenant_id: str, connector_id: str, limit: int) -> list[dict]:
    cs = t("connector_syncs")
    return [dict(r) for r in conn.execute(
        select(*[cs.c[k] for k in _SYNC_COLUMNS])
        .where(cs.c.connector_id == connector_id, cs.c.tenant_id == tenant_id)
        .order_by(cs.c.started_at.desc(), cs.c.id.desc()).limit(limit)).mappings()]


@router.get("/{connector_id}/syncs")
def list_syncs(connector_id: str, limit: int = Query(50, ge=1, le=500),
               user: Principal = Depends(require("connectors", "view")), conn=Depends(get_conn)):
    _own(conn, user.tenant_id, connector_id)
    return _syncs(conn, user.tenant_id, connector_id, limit)


@router.get("/{connector_id}/syncs.csv")
def export_syncs(connector_id: str, user: Principal = Depends(require("connectors", "view")),
                 conn=Depends(get_conn)):
    row = _own(conn, user.tenant_id, connector_id)
    rows = _syncs(conn, user.tenant_id, connector_id, 5000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    cols = [c for c in _SYNC_COLUMNS if c != "actor_user_id"]
    writer.writerow(cols)
    for r in rows:
        writer.writerow([_cell(r[c]) for c in cols])
    name = f"{row['connector_type'].strip('_')}-{row['name']}-sync-history-{today_iso()}.csv"
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(name)})


@router.get("/{connector_id}/syncs/{sync_id}")
def get_sync(connector_id: str, sync_id: str,
             user: Principal = Depends(require("connectors", "view")), conn=Depends(get_conn)):
    _own(conn, user.tenant_id, connector_id)
    cs, ce = t("connector_syncs"), t("connector_sync_errors")
    row = conn.execute(select(*[cs.c[k] for k in _SYNC_COLUMNS]).where(
        cs.c.id == sync_id, cs.c.connector_id == connector_id,
        cs.c.tenant_id == user.tenant_id)).mappings().first()
    if row is None:
        raise HTTPException(404, "sync not found")
    errors = conn.execute(select(ce.c.id, ce.c.occurred_at, ce.c.kind, ce.c.http_status,
                                 ce.c.endpoint, ce.c.message)
                          .where(ce.c.sync_id == sync_id, ce.c.tenant_id == user.tenant_id)
                          .order_by(ce.c.occurred_at)).mappings().all()
    return {**dict(row), "errors": [dict(e) for e in errors]}


@router.get("/{connector_id}/errors")
def list_errors(connector_id: str, limit: int = Query(100, ge=1, le=1000),
                user: Principal = Depends(require("connectors", "view")), conn=Depends(get_conn)):
    _own(conn, user.tenant_id, connector_id)
    ce = t("connector_sync_errors")
    return [dict(r) for r in conn.execute(
        select(ce.c.id, ce.c.sync_id, ce.c.occurred_at, ce.c.kind, ce.c.http_status,
               ce.c.endpoint, ce.c.message)
        .where(ce.c.connector_id == connector_id, ce.c.tenant_id == user.tenant_id)
        .order_by(ce.c.occurred_at.desc(), ce.c.id.desc()).limit(limit)).mappings()]


# ── what it collected ───────────────────────────────────────────────────────────────────

@router.get("/{connector_id}/objects")
def list_objects(connector_id: str, type: str | None = Query(None),
                 q: str | None = Query(None), include_gone: bool = Query(False),
                 limit: int = Query(200, ge=1, le=1000),
                 user: Principal = Depends(require("connectors", "view")), conn=Depends(get_conn)):
    _own(conn, user.tenant_id, connector_id)
    co = t("connector_objects")
    stmt = select(co.c.id, co.c.object_type, co.c.external_id, co.c.display_name, co.c.payload,
                  co.c.first_seen_at, co.c.last_seen_at, co.c.last_changed_at, co.c.gone_at
                  ).where(co.c.connector_id == connector_id, co.c.tenant_id == user.tenant_id)
    if type:
        stmt = stmt.where(co.c.object_type == type)
    if not include_gone:
        stmt = stmt.where(co.c.gone_at.is_(None))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(func.lower(func.coalesce(co.c.display_name, "")).like(like)
                          | func.lower(co.c.external_id).like(like))
    rows = [dict(r) for r in conn.execute(
        stmt.order_by(co.c.object_type, func.lower(func.coalesce(co.c.display_name, co.c.external_id)))
        .limit(limit)).mappings()]
    counts = dict(conn.execute(select(co.c.object_type, func.count()).where(
        co.c.connector_id == connector_id, co.c.tenant_id == user.tenant_id,
        co.c.gone_at.is_(None)).group_by(co.c.object_type)).all())
    return {"objects": rows, "counts": counts}


@router.get("/{connector_id}/hosts")
def list_hosts(connector_id: str, user: Principal = Depends(require("connectors", "view")),
               conn=Depends(get_conn)):
    _own(conn, user.tenant_id, connector_id)
    ih, hc = t("integration_hosts"), t("host_check_results")
    hosts = [dict(r) for r in conn.execute(
        select(ih.c.id, ih.c.external_id, ih.c.hostname, ih.c.ip_addresses, ih.c.host_kind,
               ih.c.host_kind_override, host_kinds.effective_col(ih).label("effective_kind"),
               ih.c.os_name, ih.c.os_version, ih.c.platform, ih.c.agent_name,
               ih.c.agent_version, ih.c.status, ih.c.first_seen_at, ih.c.last_seen_at,
               ih.c.asset_id)
        .where(ih.c.connector_id == connector_id, ih.c.tenant_id == user.tenant_id)
        .order_by(func.lower(func.coalesce(ih.c.hostname, ih.c.external_id)))).mappings()]
    ids = [h["id"] for h in hosts]
    counts: dict[str, dict] = {}
    if ids:
        for host_id, result, n in conn.execute(
                select(hc.c.host_id, hc.c.result, func.count())
                .where(hc.c.tenant_id == user.tenant_id, hc.c.host_id.in_(ids))
                .group_by(hc.c.host_id, hc.c.result)).all():
            counts.setdefault(host_id, {})[result] = n
    return [{**h, "checks": counts.get(h["id"], {})} for h in hosts]


@router.get("/{connector_id}/evidence", dependencies=[Depends(require("evidence", "view"))])
def connector_evidence(connector_id: str, user: Principal = Depends(require("connectors", "view")),
                       conn=Depends(get_conn)):
    row = _own(conn, user.tenant_id, connector_id)
    ctype = registry.get_type(row["connector_type"])
    es, ev, ec, controls = (t("evidence_sources"), t("evidence"), t("evidence_controls"),
                            t("controls"))
    snaps = t("connector_evidence_snapshots")
    rows = conn.execute(
        select(ev.c.id, ev.c.title, ev.c.evidence_type, ev.c.issued_at, ev.c.valid_until,
               es.c.evidence_key, es.c.first_collected_at, es.c.last_collected_at,
               es.c.source_ref)
        .select_from(es.join(ev, and_(ev.c.id == es.c.evidence_id,
                                      ev.c.tenant_id == es.c.tenant_id)))
        .where(es.c.connector_id == connector_id, es.c.tenant_id == user.tenant_id)
        .order_by(ev.c.title)).mappings().all()
    ids = [r["id"] for r in rows]
    linked: dict[str, list] = {}
    summaries: dict[str, Any] = {}
    snapshot_counts: dict[str, int] = {}
    if ids:
        for eid, cid, code in conn.execute(
                select(ec.c.evidence_id, controls.c.id, controls.c.code)
                .select_from(ec.join(controls, and_(controls.c.id == ec.c.control_id,
                                                    controls.c.tenant_id == ec.c.tenant_id)))
                .where(ec.c.tenant_id == user.tenant_id, ec.c.evidence_id.in_(ids))
                .order_by(controls.c.code)).all():
            linked.setdefault(eid, []).append({"id": cid, "code": code})
        for r in conn.execute(
                select(snaps.c.evidence_id, snaps.c.summary)
                .where(snaps.c.tenant_id == user.tenant_id, snaps.c.evidence_id.in_(ids))
                .distinct(snaps.c.evidence_id)
                .order_by(snaps.c.evidence_id, snaps.c.collected_at.desc(), snaps.c.id.desc())
        ).mappings():
            summaries[r["evidence_id"]] = r["summary"]
        snapshot_counts = dict(conn.execute(
            select(snaps.c.evidence_id, func.count()).where(
                snaps.c.tenant_id == user.tenant_id, snaps.c.evidence_id.in_(ids))
            .group_by(snaps.c.evidence_id)).all())
    codes = sorted({code for k in (ctype.evidence_keys if ctype else ())
                    for code in k.suggested_control_codes})
    by_code = dict(conn.execute(select(controls.c.code, controls.c.id).where(
        controls.c.tenant_id == user.tenant_id, controls.c.code.in_(codes))).all()) if codes else {}
    today = today_iso()
    out = []
    for r in rows:
        spec = ctype.evidence_key(r["evidence_key"]) if ctype else None
        linked_ids = {c["id"] for c in linked.get(r["id"], [])}
        suggested = [{"code": code, "control_id": by_code.get(code),
                      "linked": by_code.get(code) in linked_ids if by_code.get(code) else False}
                     for code in (spec.suggested_control_codes if spec else ())]
        out.append({**dict(r), "status": evidence_status(r["valid_until"], today),
                    "description": spec.description if spec else None,
                    "linked_controls": linked.get(r["id"], []),
                    "suggested_controls": suggested,
                    "summary": summaries.get(r["id"]),
                    "snapshot_count": snapshot_counts.get(r["id"], 0)})
    return out
