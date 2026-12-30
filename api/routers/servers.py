"""#56 — Security → Servers: the server inventory, enrolment packages and the posture reports.

  • The inventory is every `integration_hosts` row, whatever connector reported it (the bundled
    or an external Fleet, and #70's Wazuh / Zabbix), so this router never asks which tool.
  • Enrolment packages need the BUNDLED Fleet: the builder bakes its enrol secret and the
    internal CA into a .deb/.rpm/.msi/.pkg. The build runs as a BackgroundTask; the row goes
    BUILDING → READY or FAILED.
  • A download token is returned ONCE, at creation (or when a new link is issued). Only its
    sha256 is stored, so the one-liner comes back as a template with `{ref}` to fill in.
  • Pairing the bundled Fleet is a `connectors` act (it stores credentials); everything else
    here is `servers`.

Every query filters on the caller's tenant even though RLS (ENABLE + FORCE) would too.
"""

from __future__ import annotations

import csv
import datetime as dt
import functools
import io
import ipaddress
import uuid
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import FileResponse, Response
from pydantic import Field
from sqlalchemy import and_, func, insert, or_, select, update

from api.core import activity, storage
from api.core.auth import Principal
from api.core.config import settings
from api.core.database import engine, get_conn, metadata, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import StrictModel, now_iso, today_iso
from api.domain import host_kinds
from api.domain.custom_checks import CHECK_KEY_PREFIX as CUSTOM_CHECK_PREFIX
from api.domain import servers as srv
from api.integrations import engine as sync_engine
from api.integrations.base import ConnectorError
from api.rendering.filenames import attachment
# [1.6.0 #97] the register's own PHYSICAL / VIRTUAL shape rule, for assets created from a server
from api.routers.registers import _validate_asset

router = APIRouter(prefix="/servers", tags=["servers"])

_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_OPEN_VULN = ("OPEN", "IN_PROGRESS", "FIXED_PENDING_RETEST")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CATEGORY_LABEL = {"CIS": "CIS-lite hardening", "PATCH": "OS & patching", "AV": "Antivirus",
                  "USERS": "Users & admins", "FIM": "File integrity", "PORTS": "Listening ports",
                  "LOGINS": "Logins", "MONITORING": "Monitoring", "OTHER": "Other",
                  "CUSTOM": "Custom"}                               # [1.6.0 #92]


def _safe(what: str):
    """api/CLAUDE.md's route pattern: intentional HTTP errors pass through; anything else is
    logged in full and answered with a generic 500 that leaks nothing."""
    def wrap(fn):
        @functools.wraps(fn)
        def run(*a, **kw):
            try:
                return fn(*a, **kw)
            except HTTPException:
                raise
            except Exception as e:  # noqa: BLE001
                logger.error(f"{what} failed: {e!r}")
                raise HTTPException(500, "something went wrong — try again")
        return run
    return wrap


def _cell(value) -> str:
    if value is None:
        return ""
    text = ", ".join(value) if isinstance(value, list) else str(value)
    return "'" + text if text.startswith(_CSV_PREFIXES) else text


def _csv(header: list[str], rows: list[list], name: str) -> Response:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for r in rows:
        w.writerow([_cell(v) for v in r])
    return Response(content=buf.getvalue().encode("utf-8-sig"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": attachment(name)})


def _has_table(name: str) -> bool:
    return name in metadata.tables


# ── hosts ──────────────────────────────────────────────────────────────────────────────

def _host(conn, tenant_id: str, host_id: str) -> dict:
    ih = t("integration_hosts")
    row = conn.execute(select(ih).where(ih.c.id == host_id, ih.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "server not found")
    return dict(row)


def _host_rows(conn, tenant_id: str, *, source=None, status=None, os=None, host_kind=None,
               q=None, failing_check=None, include_removed=False) -> list[dict]:
    ih, c, a, hc = t("integration_hosts"), t("connectors"), t("assets"), t("host_check_results")
    failing = (select(hc.c.host_id, func.count().label("n")).where(
        hc.c.tenant_id == tenant_id, hc.c.result == "FAIL").group_by(hc.c.host_id).subquery())
    kind = host_kinds.effective_col(ih)
    stmt = (select(ih.c.id, ih.c.external_id, ih.c.hostname, ih.c.ip_addresses, ih.c.host_kind,
                   ih.c.host_kind_override, kind.label("effective_kind"), ih.c.os_name,
                   ih.c.os_version, ih.c.platform, ih.c.agent_name,
                   ih.c.agent_version, ih.c.status, ih.c.first_seen_at, ih.c.last_seen_at,
                   ih.c.asset_id, ih.c.source_type, ih.c.connector_id,
                   c.c.name.label("connector_name"), c.c.mode.label("connector_mode"),
                   a.c.name.label("asset_name"),
                   func.coalesce(failing.c.n, 0).label("failing_checks"))
            .select_from(ih.join(c, and_(c.c.id == ih.c.connector_id, c.c.tenant_id == ih.c.tenant_id))
                         .outerjoin(a, and_(a.c.id == ih.c.asset_id, a.c.tenant_id == ih.c.tenant_id))
                         .outerjoin(failing, failing.c.host_id == ih.c.id))
            .where(ih.c.tenant_id == tenant_id))
    if source:
        stmt = stmt.where(ih.c.source_type == source)
    if status:
        stmt = stmt.where(ih.c.status == status.upper())
    elif not include_removed:
        stmt = stmt.where(ih.c.status != "REMOVED")
    if os:
        like = f"%{os.lower()}%"
        stmt = stmt.where(or_(func.lower(func.coalesce(ih.c.os_name, "")).like(like),
                              func.lower(func.coalesce(ih.c.platform, "")).like(like),
                              func.lower(func.coalesce(ih.c.os_version, "")).like(like)))
    if host_kind:
        stmt = stmt.where(kind == host_kind.upper())
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(func.coalesce(ih.c.hostname, "")).like(like),
                              func.lower(ih.c.external_id).like(like),
                              func.array_to_string(ih.c.ip_addresses, " ").like(like)))
    if failing_check:
        stmt = stmt.where(ih.c.id.in_(select(hc.c.host_id).where(
            hc.c.tenant_id == tenant_id, hc.c.check_key == failing_check, hc.c.result == "FAIL")))
    return [dict(r) for r in conn.execute(
        stmt.order_by(func.lower(func.coalesce(ih.c.hostname, ih.c.external_id)), ih.c.id)).mappings()]


@router.get("")
@_safe("server list")
def list_servers(source: str | None = Query(None), status: str | None = Query(None),
                 os: str | None = Query(None), host_kind: str | None = Query(None),
                 q: str | None = Query(None), failing_check: str | None = Query(None),
                 user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    return _host_rows(conn, user.tenant_id, source=source, status=status, os=os,
                      host_kind=host_kind, q=q, failing_check=failing_check)


def _critical_cves(conn, tenant_id: str) -> int | None:
    if not _has_table("vulnerabilities"):
        return None
    v = t("vulnerabilities")
    return conn.execute(select(func.count()).select_from(v).where(
        v.c.tenant_id == tenant_id, v.c.integration_host_id.is_not(None),
        v.c.severity == "CRITICAL", v.c.status.in_(_OPEN_VULN))).scalar()


def _fleet_meta(conn, tenant_id: str) -> dict:
    co = t("connector_objects")
    rows = conn.execute(select(co.c.payload).where(
        co.c.tenant_id == tenant_id, co.c.object_type == "fleet.meta", co.c.gone_at.is_(None))
    ).scalars().all()
    dates = sorted(p.get("cve_data_as_of") for p in rows if isinstance(p, dict) and p.get("cve_data_as_of"))
    return {"cve_data_as_of": dates[-1] if dates else None}


@router.get("/summary")
@_safe("server summary")
def summary(user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    out = srv.summary_counts(conn, user.tenant_id)
    out["by_kind"] = srv.kind_counts(conn, user.tenant_id)
    out["critical_cves"] = _critical_cves(conn, user.tenant_id)
    out.update(_fleet_meta(conn, user.tenant_id))
    out["bundled"] = _bundled_state(conn, user.tenant_id)
    hc = t("host_check_results")
    out["failing_check_keys"] = [{"check_key": k, "check_name": n, "hosts": c} for k, n, c in conn.execute(
        select(hc.c.check_key, func.max(hc.c.check_name), func.count()).where(
            hc.c.tenant_id == user.tenant_id, hc.c.result == "FAIL")
        .group_by(hc.c.check_key).order_by(func.count().desc(), hc.c.check_key)).all()]
    out["sources"] = sorted(set(conn.execute(select(t("integration_hosts").c.source_type).where(
        t("integration_hosts").c.tenant_id == user.tenant_id).distinct()).scalars()))
    return out


def _bundled_state(conn, tenant_id: str) -> dict:
    reason = srv.bundled_reason(tenant_id)
    row = srv.bundled_connector(conn, tenant_id) if reason is None else None
    enabled = bool(row and row["status"] in ("ACTIVE", "ERROR"))
    config = (row.get("config") or {}) if row else {}
    try:
        main_site_url, main_site_problem = srv.main_site_url(), None
    except srv.BundledError as e:
        main_site_url, main_site_problem = None, e.message
    custom_pem = config.get("agent_custom_ca_pem")
    return {"available": reason is None, "reason": reason, "enabled": enabled,
            "connector_id": row["id"] if row else None,
            "status": row["status"] if row else None,
            "server_url": config.get("server_url") if row else None,
            "lan_host": config.get("lan_host") if row else None,
            "public_url": srv.public_url() or None,
            "agent_port": settings.agent_port,
            # [1.6.0 #96] the 443 transport
            "relay_enabled": srv.relay_enabled(),
            "main_site_url": main_site_url, "main_site_problem": main_site_problem,
            "custom_ca_sha256": srv.pem_sha256(custom_pem),
            "custom_ca_certs": srv.describe_ca_bundle(custom_pem)}


# ── reports (declared before /{host_id}) ───────────────────────────────────────────────

def _checks_by_host(conn, tenant_id: str, ids: list[str]) -> dict[str, list[dict]]:
    if not ids:
        return {}
    hc = t("host_check_results")
    out: dict[str, list[dict]] = {}
    for r in conn.execute(select(hc).where(hc.c.tenant_id == tenant_id, hc.c.host_id.in_(ids))
                          .order_by(hc.c.category, hc.c.check_key)).mappings():
        out.setdefault(r["host_id"], []).append(dict(r))
    return out


def _report_name(kind: str, ext: str) -> str:
    return f"servers-{kind}-{today_iso()}.{ext}"


@router.get("/inventory.csv")
@_safe("server inventory csv")
def inventory_csv(user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    rows = _host_rows(conn, user.tenant_id)
    header = ["hostname", "ip_addresses", "os_name", "os_version", "platform", "host_kind",
              "source", "connection", "agent", "agent_version", "status", "first_seen_at",
              "last_seen_at", "failing_checks", "linked_asset"]
    body = [[r["hostname"], r["ip_addresses"], r["os_name"], r["os_version"], r["platform"],
             r["effective_kind"], r["source_type"], r["connector_name"], r["agent_name"],
             r["agent_version"], r["status"], r["first_seen_at"], r["last_seen_at"],
             r["failing_checks"], r["asset_name"]] for r in rows]
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.report_exported", entity_type="server",
                 detail={"format": "inventory.csv", "rows": len(body)})
    return _csv(header, body, _report_name("inventory", "csv"))


@router.get("/posture.csv")
@_safe("server posture csv")
def posture_csv(user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    hosts = _host_rows(conn, user.tenant_id)
    checks = _checks_by_host(conn, user.tenant_id, [h["id"] for h in hosts])
    header = ["hostname", "source", "category", "check_key", "check", "result", "checked_at",
              "first_failed_at"]
    body = [[h["hostname"], h["source_type"], CATEGORY_LABEL.get(c["category"], c["category"]),
             c["check_key"], c["check_name"], c["result"], c["checked_at"], c["first_failed_at"]]
            for h in hosts for c in checks.get(h["id"], [])]
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.report_exported", entity_type="server",
                 detail={"format": "posture.csv", "rows": len(body)})
    return _csv(header, body, _report_name("posture", "csv"))


def _md(v) -> str:
    return (str(v) if v is not None else "").replace("\\", "\\\\").replace("|", "\\|") \
        .replace("\n", " ") or "—"


@router.get("/report.pdf")
@_safe("server posture pdf")
def report_pdf(user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    from api.rendering import branding, render
    hosts = _host_rows(conn, user.tenant_id)
    checks = _checks_by_host(conn, user.tenant_id, [h["id"] for h in hosts])
    counts = srv.summary_counts(conn, user.tenant_id)
    crit = _critical_cves(conn, user.tenant_id)
    today = today_iso()
    parts = [f"Generated {today}. {counts['enrolled']} server(s); {counts['online_24h']} online in "
             f"the last 24 hours; {counts['failing_checks']} failing check(s) on "
             f"{counts['failing_hosts']} server(s)"
             + (f"; {crit} open critical host CVE(s)." if crit is not None else "."), "",
             "## Inventory", ""]
    if not hosts:
        parts.append("No servers have reported yet.")
    else:
        parts += ["| Server | Type | IP | OS | Source | Agent | Status | Last seen | Failing |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for h in hosts:
            parts.append(f"| {_md(h['hostname'])} | "
                         f"{_md(host_kinds.LABELS.get(h['effective_kind'], h['effective_kind']))} | "
                         f"{_md(', '.join(h['ip_addresses'] or []))} | "
                         f"{_md(h['os_version'] or h['os_name'])} | {_md(h['source_type'])} | "
                         f"{_md(h['agent_version'])} | {_md(h['status'])} | "
                         f"{_md((h['last_seen_at'] or '')[:16].replace('T', ' '))} | "
                         f"{h['failing_checks']} |")
    parts += ["", "## Compliance checks", ""]
    any_checks = False
    for h in hosts:
        rows = checks.get(h["id"], [])
        if not rows:
            continue
        any_checks = True
        parts += [f"### {_md(h['hostname'])}", "", "| Category | Check | Result | First failed |",
                  "|---|---|---|---|"]
        for c in rows:
            parts.append(f"| {_md(CATEGORY_LABEL.get(c['category'], c['category']))} | "
                         f"{_md(c['check_name'])} | {_md(c['result'])} | "
                         f"{_md((c['first_failed_at'] or '')[:10])} |")
        parts.append("")
    if not any_checks:
        parts.append("No compliance checks have been collected yet.")
    lh = branding.letterhead(conn, user.tenant_id)
    pdf, _engine = render.render_pdf(
        title="Server compliance posture report", body_md="\n".join(parts),
        classification="INTERNAL", version_label=today, status="REPORT", org=lh["org"],
        logo_data_uri=lh["logo_data_uri"], logo_w=lh["width"], logo_h=lh["height"])
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.report_exported", entity_type="server",
                 detail={"format": "report.pdf", "rows": len(hosts)})
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": attachment(_report_name("posture", "pdf"))})


# ── the bundled Fleet (connectors.* — it stores credentials) ───────────────────────────

class EnableIn(StrictModel):
    lan_host: str = Field(min_length=1, max_length=500)


@router.get("/bundled")
@_safe("bundled fleet state")
def bundled_state(user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    return _bundled_state(conn, user.tenant_id)


@router.post("/bundled/enable")
@_safe("enable bundled fleet")
def enable_bundled(body: EnableIn, user: Principal = Depends(require("connectors", "add"))):
    with engine.connect() as conn:
        org = conn.execute(select(t("tenants").c.name).where(
            t("tenants").c.id == user.tenant_id)).scalar()
    try:
        out = srv.enable_bundled(user.tenant_id, user.user_id, body.lan_host, org)
    except srv.BundledError as e:
        raise HTTPException(e.status, e.message)
    return out


@router.post("/bundled/server-cert")
@_safe("reissue gateway certificate")
def reissue_cert(body: EnableIn, user: Principal = Depends(require("connectors", "edit"))):
    if srv.bundled_reason(user.tenant_id):
        raise HTTPException(404, "the bundled Fleet is not available to this organisation")
    try:
        return srv.reissue_server_cert(user.tenant_id, user.user_id, body.lan_host)
    except srv.BundledError as e:
        raise HTTPException(e.status, e.message)


class CustomCaIn(StrictModel):
    pem: str = Field(min_length=1, max_length=srv.MAX_CA_PEM)


def _bundled_for_ca(conn, tenant_id: str) -> dict:
    if srv.bundled_reason(tenant_id):
        raise HTTPException(404, "the bundled Fleet is not available to this organisation")
    row = srv.bundled_connector(conn, tenant_id)
    if row is None or row["status"] not in ("ACTIVE", "ERROR"):
        raise HTTPException(409, "Enable the bundled Fleet in Integrations first.")
    return row


@router.put("/bundled/custom-ca")
@_safe("set custom agent CA")
def set_custom_ca(body: CustomCaIn, user: Principal = Depends(require("connectors", "edit"))):
    """A company CA for 443 packages whose site certificate comes from an internal CA. A CA
    certificate is public, so it lives in the connector's config, not its credentials."""
    try:
        pem, certs = srv.custom_ca_bundle(body.pem)
    except srv.BundledError as e:
        raise HTTPException(e.status, e.message)
    c = t("connectors")
    with engine.begin() as conn:
        row = _bundled_for_ca(conn, user.tenant_id)
        config = {**(row.get("config") or {}), "agent_custom_ca_pem": pem}
        conn.execute(update(c).where(c.c.id == row["id"], c.c.tenant_id == user.tenant_id)
                     .values(config=config))
    sha = srv.pem_sha256(pem)
    logger.info(f"custom agent CA set for tenant {user.tenant_id}: sha256={sha}")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.custom_ca_set", entity_type="connector", entity_id=row["id"],
                 detail={"sha256": sha, "certificates": [x["sha256"] for x in certs]})
    return {"custom_ca_sha256": sha, "custom_ca_certs": certs}


@router.delete("/bundled/custom-ca")
@_safe("clear custom agent CA")
def clear_custom_ca(user: Principal = Depends(require("connectors", "edit"))):
    """Packages already built keep the CA baked into them; only new CUSTOM builds stop."""
    c = t("connectors")
    with engine.begin() as conn:
        row = _bundled_for_ca(conn, user.tenant_id)
        config = dict(row.get("config") or {})
        old = srv.pem_sha256(config.pop("agent_custom_ca_pem", None))
        if old:
            conn.execute(update(c).where(c.c.id == row["id"], c.c.tenant_id == user.tenant_id)
                         .values(config=config))
    if old:
        logger.info(f"custom agent CA cleared for tenant {user.tenant_id}: sha256={old}")
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                     action="server.custom_ca_cleared", entity_type="connector",
                     entity_id=row["id"], detail={"sha256": old})
    return {"ok": True, "cleared": bool(old)}


# ── enrolment packages ─────────────────────────────────────────────────────────────────

class EnrollmentIn(StrictModel):
    os: str = Field(pattern="^(DEB|RPM|MSI|PKG)$")
    label: str = Field(min_length=1, max_length=120)
    # [1.6.0 #96] How the package reaches Fleet, and what it trusts (default: by transport).
    transport: Literal["MAIN_SITE", "AGENT_PORT"] = "MAIN_SITE"
    ca_mode: Literal["SYSTEM", "CUSTOM", "INTERNAL"] | None = None
    # AGENT_PORT only: which of the gateway certificate's LAN names the package uses.
    lan_host: str | None = Field(None, max_length=255)


_ENR_COLUMNS = ("id", "connector_id", "label", "package_os", "lan_host", "status",
                "package_sha256", "orbit_version", "osquery_version", "build_error",
                "download_expires_at", "max_downloads", "download_count", "last_downloaded_at",
                "created_by_user_id", "created_at", "updated_at", "revoked_at",
                "transport", "fleet_url", "ca_mode", "ca_sha256")


def _enrollment(conn, tenant_id: str, enrollment_id: str) -> dict:
    ae = t("agent_enrollments")
    row = conn.execute(select(ae).where(ae.c.id == enrollment_id, ae.c.tenant_id == tenant_id)
                       ).mappings().first()
    if row is None:
        raise HTTPException(404, "enrolment package not found")
    return dict(row)


def _public_enrollment(row: dict, *, created_by: str | None = None, now: str | None = None) -> dict:
    out: dict[str, Any] = {k: row.get(k) for k in _ENR_COLUMNS}
    status = srv.effective_status(row, now)
    out.update(status=status, os_label=srv.OS_LABEL[row["package_os"]],
               downloads_left=max(0, row["max_downloads"] - row["download_count"]),
               last_download_ip=str(row["last_download_ip"]) if row.get("last_download_ip") else None,
               created_by=created_by, package_filename=srv.package_filename(row)
               if row["status"] == "READY" else None,
               one_liner_template=srv.one_liner_template(row) if status == "READY" else None,
               one_liner_unavailable=None)
    if status == "READY" and out["one_liner_template"] is None:
        out["one_liner_unavailable"] = (
            f"AuditRail is not served over HTTPS at {srv.public_url() or 'AGENT_PUBLIC_URL'}, so a "
            "pinned one-liner cannot be offered. Download the package and copy it over instead.")
    if status == "FAILED" and row["status"] == "BUILDING":
        out["build_error"] = "the build was interrupted — create a new package"
    return out


def _creators(conn, tenant_id: str, ids: set) -> dict:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    u = t("users")
    return dict(conn.execute(select(u.c.id, u.c.full_name).where(u.c.id.in_(sorted(ids)))).all())


def _bundled_or_409(conn, tenant_id: str) -> dict:
    reason = srv.bundled_reason(tenant_id)
    if reason:
        raise HTTPException(409, reason)
    row = srv.bundled_connector(conn, tenant_id)
    if row is None or row["status"] not in ("ACTIVE", "ERROR") or not row["credentials_ciphertext"]:
        raise HTTPException(409, "Enable the bundled Fleet in Integrations before adding servers.")
    return row


def _link(row: dict, tenant_id: str, token: str) -> dict:
    base = srv.install_base(tenant_id, token)
    return {"token": token, "ref": f"{tenant_id}.{token}", "install_base": base,
            "install_sh": f"{base}/install.sh", "install_ps1": f"{base}/install.ps1",
            "ca_pem": f"{base}/ca.pem"}


def _transport(body: EnrollmentIn, bundled: dict) -> dict:
    """The package's URL and trust, decided before anything is stored."""
    ca_mode = body.ca_mode or srv.DEFAULT_CA_MODE[body.transport]
    if ca_mode not in srv.TRANSPORT_CA_MODES[body.transport]:
        raise HTTPException(400, "through the main site a package trusts the agent's bundled CA "
                                 "store (SYSTEM) or a custom CA (CUSTOM); the dedicated agent "
                                 "port uses AuditRail's internal CA (INTERNAL)")
    config = bundled.get("config") or {}
    lan_host = (body.lan_host or "").strip() or None
    if body.transport == "MAIN_SITE":
        if lan_host:
            raise HTTPException(400, "lan_host applies only to the dedicated agent port (AGENT_PORT)")
        if not srv.relay_enabled():
            raise HTTPException(409, "The agent relay is off on this server (AGENT_RELAY_ENABLED="
                                     "false). Use the dedicated agent port, or turn the relay on.")
        try:
            url = srv.main_site_url()
        except srv.BundledError as e:
            raise HTTPException(e.status, e.message)
    else:
        known = srv.split_hosts(config.get("lan_host") or "") if config.get("lan_host") else []
        try:
            chosen = srv.split_hosts(lan_host)[0] if lan_host else (known[0] if known else None)
        except srv.BundledError as e:
            raise HTTPException(e.status, e.message)
        if chosen is None:
            raise HTTPException(409, "the bundled Fleet has no LAN host name — enable it again")
        if chosen not in known:
            raise HTTPException(400, f"{chosen} is not on the gateway certificate "
                                     f"({', '.join(known)}). Add it under Integrations → Fleet "
                                     "(new gateway certificate) first.")
        lan_host, url = chosen, srv.agent_server_url("AGENT_PORT", chosen)
    sha = None
    if ca_mode == "CUSTOM":
        sha = srv.pem_sha256(config.get("agent_custom_ca_pem"))
        if not sha:
            raise HTTPException(409, "Upload the custom CA certificate first.")
    elif ca_mode == "INTERNAL":
        sha = srv.pem_sha256(config.get("agent_ca_pem"))
    return {"transport": body.transport, "fleet_url": url, "ca_mode": ca_mode, "ca_sha256": sha,
            "lan_host": lan_host}


@router.post("/enrollments", status_code=201)
@_safe("create enrolment package")
def create_enrollment(body: EnrollmentIn, background: BackgroundTasks,
                      user: Principal = Depends(require("servers", "add"))):
    token = srv.new_token()
    eid = str(uuid.uuid4())
    ae = t("agent_enrollments")
    with engine.begin() as conn:
        bundled = _bundled_or_409(conn, user.tenant_id)
        how = _transport(body, bundled)
        conn.execute(insert(ae).values(
            id=eid, tenant_id=user.tenant_id, connector_id=bundled["id"], label=body.label.strip(),
            package_os=body.os, status="BUILDING",
            download_token_hash=srv.token_hash(token),
            download_expires_at=_expiry(), max_downloads=settings.agent_max_downloads,
            created_by_user_id=user.user_id, **how))
        row = _enrollment(conn, user.tenant_id, eid)
    background.add_task(srv.build_enrollment, user.tenant_id, eid)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.enrollment_created", entity_type="agent_enrollment", entity_id=eid,
                 detail={"os": body.os, "label": body.label.strip(), "transport": how["transport"],
                         "fleet_url": how["fleet_url"], "ca_mode": how["ca_mode"]})
    return {**_public_enrollment(row), "link": _link(row, user.tenant_id, token)}


def _expiry() -> str:
    hours = max(1, settings.agent_download_ttl_hours)
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


@router.get("/enrollments")
@_safe("list enrolment packages")
def list_enrollments(user: Principal = Depends(require("servers", "view")), conn=Depends(get_conn)):
    ae = t("agent_enrollments")
    rows = [dict(r) for r in conn.execute(select(ae).where(ae.c.tenant_id == user.tenant_id)
                                          .order_by(ae.c.created_at.desc(), ae.c.id)).mappings()]
    names = _creators(conn, user.tenant_id, {r["created_by_user_id"] for r in rows})
    now = now_iso()
    return [_public_enrollment(r, created_by=names.get(r["created_by_user_id"]), now=now) for r in rows]


@router.get("/enrollments/{enrollment_id}")
@_safe("enrolment package")
def get_enrollment(enrollment_id: str, user: Principal = Depends(require("servers", "view")),
                   conn=Depends(get_conn)):
    row = _enrollment(conn, user.tenant_id, enrollment_id)
    names = _creators(conn, user.tenant_id, {row["created_by_user_id"]})
    return _public_enrollment(row, created_by=names.get(row["created_by_user_id"]))


@router.post("/enrollments/{enrollment_id}/link")
@_safe("reissue install link")
def reissue_link(enrollment_id: str, user: Principal = Depends(require("servers", "add"))):
    """A fresh token for a READY package: new expiry, download count back to zero. The old
    link stops working at once."""
    token = srv.new_token()
    ae = t("agent_enrollments")
    with engine.begin() as conn:
        row = _enrollment(conn, user.tenant_id, enrollment_id)
        if row["status"] != "READY" or row["revoked_at"]:
            raise HTTPException(409, "only a ready, unrevoked package can get a new install link")
        conn.execute(update(ae).where(ae.c.id == enrollment_id, ae.c.tenant_id == user.tenant_id)
                     .values(download_token_hash=srv.token_hash(token), download_expires_at=_expiry(),
                             download_count=0))
        row = _enrollment(conn, user.tenant_id, enrollment_id)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.enrollment_link_issued", entity_type="agent_enrollment",
                 entity_id=enrollment_id)
    return {**_public_enrollment(row), "link": _link(row, user.tenant_id, token)}


@router.get("/enrollments/{enrollment_id}/package")
@_safe("download enrolment package")
def download_package(enrollment_id: str, user: Principal = Depends(require("servers", "add"))):
    """The authenticated download for SCP / USB transfer. Not counted against the LAN link."""
    files = t("files")
    with engine.connect() as conn:
        row = _enrollment(conn, user.tenant_id, enrollment_id)
        if row["status"] != "READY" or not row["package_file_id"]:
            raise HTTPException(409, "the package is not ready")
        f = conn.execute(select(files.c.storage_key).where(
            files.c.id == row["package_file_id"], files.c.tenant_id == user.tenant_id,
            files.c.purpose == "AGENT_PACKAGE")).scalar()
    if not f:
        raise HTTPException(404, "package file not found")
    path = storage.path_for(f)
    if not path.exists():
        raise HTTPException(410, "the package file is missing from the vault — build a new one")
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.package_downloaded", entity_type="agent_enrollment",
                 entity_id=enrollment_id, detail={"os": row["package_os"]})
    return FileResponse(path, media_type="application/octet-stream",
                        headers={"Content-Disposition": attachment(srv.package_filename(row)),
                                 "X-Content-SHA256": row["package_sha256"] or ""})


@router.delete("/enrollments/{enrollment_id}")
@_safe("revoke enrolment package")
def revoke_enrollment(enrollment_id: str, rotate_enroll_secret: bool = Query(False),
                      user: Principal = Depends(require("servers", "delete"))):
    """Revoke the install link at once. With `rotate_enroll_secret`, also replace the bundled
    Fleet's enrol secret, so NO package built before now can enrol a new host (hosts already
    enrolled keep reporting)."""
    ae = t("agent_enrollments")
    with engine.begin() as conn:
        row = _enrollment(conn, user.tenant_id, enrollment_id)
        if row["status"] != "REVOKED":
            conn.execute(update(ae).where(ae.c.id == enrollment_id, ae.c.tenant_id == user.tenant_id)
                         .values(status="REVOKED", revoked_at=now_iso()))
        bundled = srv.bundled_connector(conn, user.tenant_id)
    rotated = False
    if rotate_enroll_secret and bundled and bundled["credentials_ciphertext"]:
        rotated = _rotate_enroll_secret(user.tenant_id, bundled)
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id,
                 action="server.enrollment_revoked", entity_type="agent_enrollment",
                 entity_id=enrollment_id, detail={"enroll_secret_rotated": rotated})
    return {"ok": True, "enroll_secret_rotated": rotated}


def _rotate_enroll_secret(tenant_id: str, bundled: dict) -> bool:
    import secrets as _secrets
    creds = sync_engine._decrypt(bundled)
    secret = _secrets.token_urlsafe(32)
    http = srv._fleet(creds.get("api_token"))
    try:
        http.request("POST", "/api/v1/fleet/spec/enroll_secret",
                     json={"spec": {"secrets": [{"secret": secret}]}})
    except ConnectorError as e:
        raise HTTPException(502, f"the link is revoked, but Fleet refused the new enrol secret: "
                                 f"{e.message}")
    finally:
        http.close()
    srv._save_credentials(tenant_id, bundled["id"], {**creds, "enroll_secret": secret})
    return True


# ── one server (declared last: /{host_id} would capture the static paths) ──────────────

def _vulns_for(conn, tenant_id: str, host: dict) -> dict:
    if _has_table("vulnerabilities"):
        v = t("vulnerabilities")
        counts = dict(conn.execute(select(v.c.severity, func.count()).where(
            v.c.tenant_id == tenant_id, v.c.integration_host_id == host["id"],
            v.c.status.in_(_OPEN_VULN)).group_by(v.c.severity)).all())
        return {"source": "register", "counts": {s: counts.get(s, 0) for s in SEVERITIES},
                "cves": []}
    co = t("connector_objects")
    payload = conn.execute(select(co.c.payload).where(
        co.c.tenant_id == tenant_id, co.c.connector_id == host["connector_id"],
        co.c.object_type == "fleet.host_cves", co.c.external_id == host["external_id"])).scalar()
    cves = (payload or {}).get("cves") or []
    from api.integrations.connectors.fleet import severity_for
    counts = {s: 0 for s in SEVERITIES}
    for c in cves:
        counts[severity_for(c.get("cvss_score"))] += 1
    return {"source": "agent", "counts": counts, "cves": cves[:200]}


@router.get("/{host_id}")
@_safe("server detail")
def server_detail(host_id: str, user: Principal = Depends(require("servers", "view")),
                  conn=Depends(get_conn)):
    host = _host(conn, user.tenant_id, host_id)
    # The list row's joined fields (connector mode/name, asset name, failing count), so the
    # drawer and the table describe a server the same way.
    listed = next((r for r in _host_rows(conn, user.tenant_id, include_removed=True,
                                         q=host["hostname"] or host["external_id"])
                   if r["id"] == host_id), {})
    host = {**host, **listed}
    c, a, co = t("connectors"), t("assets"), t("connector_objects")
    connector = conn.execute(select(c.c.id, c.c.name, c.c.mode, c.c.connector_type, c.c.last_success_at)
                             .where(c.c.id == host["connector_id"], c.c.tenant_id == user.tenant_id)
                             ).mappings().first()
    asset = None
    if host["asset_id"]:
        asset = conn.execute(select(a.c.id, a.c.name, a.c.hostname, a.c.ip_address).where(
            a.c.id == host["asset_id"], a.c.tenant_id == user.tenant_id)).mappings().first()
    checks = _checks_by_host(conn, user.tenant_id, [host_id]).get(host_id, [])
    groups: dict[str, list] = {}
    for ch in checks:
        # [1.6.0 #92] custom checks (check_key custom.<slug>) get their own group, with severity
        custom = ch["check_key"].startswith(CUSTOM_CHECK_PREFIX)
        groups.setdefault("CUSTOM" if custom else ch["category"], []).append(
            {**{k: ch[k] for k in ("check_key", "check_name", "result", "checked_at",
                                   "first_failed_at", "detail")},
             "severity": (ch["detail"] or {}).get("severity") if custom else None})
    reports = {}
    for r in conn.execute(select(co.c.payload, co.c.last_changed_at, co.c.last_seen_at).where(
            co.c.tenant_id == user.tenant_id, co.c.connector_id == host["connector_id"],
            co.c.object_type == "fleet.host_report", co.c.gone_at.is_(None),
            co.c.external_id.like(f"{host['external_id']}:%"))).mappings():
        p = r["payload"] or {}
        if p.get("evidence_key"):
            reports[p["evidence_key"]] = {"rows": p.get("rows") or [],
                                          "changed_at": r["last_changed_at"],
                                          "seen_at": r["last_seen_at"]}
    return {**host,
            "connector": dict(connector) if connector else None,
            "asset": dict(asset) if asset else None,
            "checks": [{"category": k, "label": CATEGORY_LABEL.get(k, k), "checks": v}
                       for k, v in groups.items()],
            "check_counts": {r: sum(1 for x in checks if x["result"] == r)
                             for r in ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE")},
            "vulnerabilities": _vulns_for(conn, user.tenant_id, host),
            "reports": reports}


HostKind = Literal["SERVER", "WORKSTATION", "NETWORK_DEVICE", "CONTAINER_HOST", "OTHER"]


class ServerPatch(StrictModel):
    asset_id: str | None = None
    # [1.6.0 #97] a person's Server / Workstation tag; null goes back to the detected kind
    host_kind_override: HostKind | None = None


@router.patch("/{host_id}")
@_safe("update server")
def update_server(host_id: str, body: ServerPatch,
                  user: Principal = Depends(require("servers", "edit"))):
    sent = body.model_dump(exclude_unset=True)
    ih, a = t("integration_hosts"), t("assets")
    with engine.begin() as conn:
        _host(conn, user.tenant_id, host_id)
        vals: dict[str, Any] = {}
        if "asset_id" in sent:
            if body.asset_id and not conn.execute(select(a.c.id).where(
                    a.c.id == body.asset_id, a.c.tenant_id == user.tenant_id)).first():
                raise HTTPException(400, "asset not found in this organisation")
            vals["asset_id"] = body.asset_id or None
        if "host_kind_override" in sent:
            vals["host_kind_override"] = body.host_kind_override
        if vals:
            conn.execute(update(ih).where(ih.c.id == host_id, ih.c.tenant_id == user.tenant_id)
                         .values(**vals))
    if vals:
        activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="server.updated",
                     entity_type="server", entity_id=host_id, detail=vals)
    with engine.connect() as conn:
        return next(r for r in _host_rows(conn, user.tenant_id, include_removed=True)
                    if r["id"] == host_id)


def _first_ipv4(ips: list[str] | None) -> str | None:
    for raw in ips or []:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_loopback and not ip.is_unspecified:
            return str(ip)
    return None


def _hardware_serial(conn, tenant_id: str, host: dict) -> str | None:
    co = t("connector_objects")
    payload = conn.execute(select(co.c.payload).where(
        co.c.tenant_id == tenant_id, co.c.connector_id == host["connector_id"],
        co.c.object_type == "fleet.host", co.c.external_id == host["external_id"])).scalar()
    serial = payload.get("hardware_serial") if isinstance(payload, dict) else None
    return (str(serial).strip() or None) if serial else None


def asset_values_for(conn, tenant_id: str, host: dict) -> dict:
    """The assets row a host becomes (#97). VIRTUAL, because a register asset with a hostname
    and an IP is VIRTUAL by the registers' shape rule; the hardware serial (PHYSICAL-only there)
    goes into the description instead."""
    kind = host_kinds.effective(host)
    os_text = host.get("os_version") or host.get("os_name") or host.get("platform")
    serial = _hardware_serial(conn, tenant_id, host)
    lines = [f"OS: {os_text}" if os_text else None,
             f"Hardware serial: {serial}" if serial else None,
             "Created from Servers."]
    return {"name": (host.get("hostname") or host["external_id"])[:200], "asset_type": "VIRTUAL",
            "subtype": host_kinds.ASSET_SUBTYPE.get(kind), "hostname": host.get("hostname"),
            "ip_address": _first_ipv4(host.get("ip_addresses")),
            "description": "\n".join(x for x in lines if x)}


@router.post("/{host_id}/asset", status_code=201)
@_safe("create asset from server")
def create_asset_for_server(host_id: str, user: Principal = Depends(require("servers", "edit")),
                            _assets: Principal = Depends(require("assets", "add"))):
    """Create an asset in the register from this server and link the two, in one transaction.
    409 when the server is already linked; 409 with `candidate_asset_id` when an asset with the
    same hostname (or name) exists, so the caller can link that one instead of a duplicate."""
    ih, a = t("integration_hosts"), t("assets")
    with engine.begin() as conn:
        host = conn.execute(select(ih).where(ih.c.id == host_id, ih.c.tenant_id == user.tenant_id)
                            .with_for_update()).mappings().first()
        if host is None:
            raise HTTPException(404, "server not found")
        host = dict(host)
        if host["asset_id"]:
            raise HTTPException(409, "this server is already linked to an asset — unlink it first")
        vals = asset_values_for(conn, user.tenant_id, host)
        names = {n.lower() for n in (vals["name"], vals["hostname"]) if n}
        candidate = conn.execute(select(a.c.id, a.c.name).where(
            a.c.tenant_id == user.tenant_id,
            or_(func.lower(a.c.hostname).in_(names), func.lower(a.c.name).in_(names)))
            .order_by(a.c.hostname.is_(None), a.c.created_at, a.c.id).limit(1)).mappings().first()
        if candidate:
            raise HTTPException(409, {
                "message": f"an asset named {candidate['name']} already has this hostname — link "
                           "it instead of creating a duplicate",
                "candidate_asset_id": candidate["id"], "candidate_asset_name": candidate["name"]})
        _validate_asset(vals)
        aid, now = str(uuid.uuid4()), now_iso()
        conn.execute(insert(a).values(id=aid, tenant_id=user.tenant_id, created_at=now,
                                      updated_at=now, **vals))
        conn.execute(update(ih).where(ih.c.id == host_id, ih.c.tenant_id == user.tenant_id)
                     .values(asset_id=aid))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="asset.created",
                 entity_type="asset", entity_id=aid,
                 detail={"name": vals["name"], "from_server": host_id})
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="server.updated",
                 entity_type="server", entity_id=host_id,
                 detail={"asset_id": aid, "asset_created": True})
    return {"asset_id": aid, "asset": {"id": aid, "name": vals["name"], "hostname": vals["hostname"],
                                       "ip_address": vals["ip_address"], "subtype": vals["subtype"]}}


@router.delete("/{host_id}")
@_safe("remove server")
def remove_server(host_id: str, user: Principal = Depends(require("servers", "delete"))):
    """Mark the server REMOVED and, for a Fleet host, delete it in Fleet too. History, checks
    and evidence stay. An agent still installed re-enrols and reappears; uninstall it first
    (_docker/AGENT.md)."""
    ih, c = t("integration_hosts"), t("connectors")
    with engine.connect() as conn:
        host = _host(conn, user.tenant_id, host_id)
        connector = conn.execute(select(c).where(c.c.id == host["connector_id"],
                                                 c.c.tenant_id == user.tenant_id)).mappings().first()
    fleet_deleted = False
    if connector and connector["connector_type"] == srv.FLEET_TYPE \
            and connector["credentials_ciphertext"] and host["status"] != "REMOVED":
        try:
            creds = sync_engine._decrypt(dict(connector))
            http = sync_engine.make_http(dict(connector))
            try:
                from api.integrations.connectors.fleet import authenticate
                authenticate(http, creds.get("api_token") or "")
                http.request("DELETE", f"/api/v1/fleet/hosts/{host['external_id']}", ok=(404,))
                fleet_deleted = True
            finally:
                http.close()
        except ConnectorError as e:
            raise HTTPException(502, f"Fleet refused to delete the host: {e.message}")
    with engine.begin() as conn:
        conn.execute(update(ih).where(ih.c.id == host_id, ih.c.tenant_id == user.tenant_id)
                     .values(status="REMOVED"))
    activity.log(tenant_id=user.tenant_id, actor_user_id=user.user_id, action="server.removed",
                 entity_type="server", entity_id=host_id,
                 detail={"hostname": host["hostname"], "fleet_deleted": fleet_deleted})
    return {"ok": True, "fleet_deleted": fleet_deleted}
