"""#56 — PUBLIC, unauthenticated: the LAN installer for the auditrail-agent.

    GET /api/agent/i/{tenant_id}.{token}/install.sh    Linux (.deb/.rpm) and macOS (.pkg)
    GET /api/agent/i/{tenant_id}.{token}/install.ps1   Windows (.msi)
    GET /api/agent/i/{tenant_id}.{token}/package       the package itself (counted)
    GET /api/agent/i/{tenant_id}.{token}/ca.pem        the internal CA agents trust

The tenant id is in the URL, so each route binds it as the request's scope and only then looks
up sha256(token) — UNDER row-level security. No SECURITY DEFINER lookup is needed, and an
unknown tenant, a wrong tenant prefix, an unknown, expired, revoked or used-up token and a
package of the wrong OS all answer the same 404, so the route says nothing about which part
was wrong.

`package` serves only a `files` row with purpose AGENT_PACKAGE, which only the build path in
api/domain/servers.py writes: a token can never reach an evidence upload or any other file.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy import select, update

from api.core import activity, storage
from api.core.client_ip import client_ip
from api.core.database import engine, set_request_tenant, t
from api.core.util import now_iso
from api.domain import servers as srv

public_router = APIRouter(prefix="/agent", tags=["agent installer (public)"])

NOT_FOUND = "Not found."
_NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def _resolve(ref: str) -> tuple[str, dict]:
    parsed = srv.parse_ref(ref)
    if parsed is None:
        raise HTTPException(404, NOT_FOUND)
    tenant_id, token = parsed
    set_request_tenant(tenant_id)
    ae = t("agent_enrollments")
    with engine.connect() as conn:
        row = conn.execute(select(ae).where(
            ae.c.tenant_id == tenant_id, ae.c.download_token_hash == srv.token_hash(token))
        ).mappings().first()
    if row is None or not srv.downloadable(dict(row)):
        raise HTTPException(404, NOT_FOUND)
    return tenant_id, dict(row)


@public_router.get("/i/{ref}/install.sh")
def install_sh(ref: str):
    tenant_id, row = _resolve(ref)
    if row["package_os"] not in ("DEB", "RPM", "PKG") or not row["install_spki_sha256"]:
        raise HTTPException(404, NOT_FOUND)
    body = srv.install_sh(row, srv.install_base(tenant_id, ref.partition(".")[2]))
    return PlainTextResponse(body, media_type="text/x-shellscript; charset=utf-8", headers=_NO_STORE)


@public_router.get("/i/{ref}/install.ps1")
def install_ps1(ref: str):
    tenant_id, row = _resolve(ref)
    if row["package_os"] != "MSI" or not row["install_cert_sha256"]:
        raise HTTPException(404, NOT_FOUND)
    body = srv.install_ps1(row, srv.install_base(tenant_id, ref.partition(".")[2]))
    return PlainTextResponse(body, media_type="text/plain; charset=utf-8", headers=_NO_STORE)


@public_router.get("/i/{ref}/ca.pem")
def ca_pem(ref: str):
    tenant_id, row = _resolve(ref)
    c = t("connectors")
    with engine.connect() as conn:
        config = conn.execute(select(c.c.config).where(
            c.c.id == row["connector_id"], c.c.tenant_id == tenant_id)).scalar() or {}
    pem = config.get("agent_ca_pem")
    if not pem:
        raise HTTPException(404, NOT_FOUND)
    return PlainTextResponse(pem, media_type="application/x-pem-file", headers=_NO_STORE)


@public_router.get("/i/{ref}/package")
def package(ref: str, request: Request):
    tenant_id, row = _resolve(ref)
    ae, files = t("agent_enrollments"), t("files")
    ip = srv.safe_ip(client_ip(request))
    now = now_iso()
    with engine.begin() as conn:
        key = conn.execute(select(files.c.storage_key).where(
            files.c.id == row["package_file_id"], files.c.tenant_id == tenant_id,
            files.c.purpose == "AGENT_PACKAGE")).scalar()
        if not key:
            raise HTTPException(404, NOT_FOUND)
        # The limit is enforced in the UPDATE itself, so two concurrent downloads cannot both
        # take the last one.
        counted = conn.execute(update(ae).where(
            ae.c.id == row["id"], ae.c.tenant_id == tenant_id, ae.c.status == "READY",
            ae.c.revoked_at.is_(None), ae.c.download_count < ae.c.max_downloads,
            ae.c.download_expires_at > now,
        ).values(download_count=ae.c.download_count + 1, last_downloaded_at=now,
                 last_download_ip=ip).returning(ae.c.download_count)).scalar()
        if counted is None:
            raise HTTPException(404, NOT_FOUND)
    path = storage.path_for(key)
    if not path.exists():
        raise HTTPException(404, NOT_FOUND)
    activity.log(tenant_id=tenant_id, actor_user_id=None, actor_kind="external", actor_ip=ip,
                 actor_label=f"agent installer · {row['label']}"[:200],
                 action="server.package_downloaded", entity_type="agent_enrollment",
                 entity_id=row["id"], detail={"os": row["package_os"], "download": counted,
                                              "max_downloads": row["max_downloads"]})
    return FileResponse(path, media_type="application/octet-stream",
                        headers={**_NO_STORE, "Content-Disposition":
                                 f'attachment; filename="{srv.package_filename(row)}"'})
