"""Public, unauthenticated signing — the magic link (Sprint 3 / M9b · D-SIGN).

No session. The 256-bit token in the URL *is* the credential; we store only
sha256(token), so the raw value exists nowhere in the DB — solely in the link.

Everything (tenant, document, signer) is derived from the token row, and no
client-supplied id is ever trusted, so a token can only act within its own
tenant. RLS is live (#25: the app connects as the non-owner app_rw), so with no
JWT this route binds audit_rail.tenant_id itself, from the token, through the
SECURITY DEFINER lookup signing_token_tenant() (see _bind_token_tenant). The
derive-from-the-token discipline stays as defence in depth alongside RLS.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import insert, select, text, update

from api.core import activity, storage, webhooks
from api.core.client_ip import client_ip
from api.core.database import engine, set_request_tenant, t
from api.rendering.html_sanitize import IMG_SRC_RE
from api.core.util import StrictModel, now_iso

router = APIRouter(prefix="/sign", tags=["signing"])

_GONE = {
    "consumed": "This link has already been used.",
    "revoked": "This link has been revoked.",
    "expired": "This link has expired.",
}


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _token_state(tok) -> str:
    """LIVE, or why not. ISO-8601 UTC strings compare lexicographically == chronologically."""
    if tok["revoked_at"]:
        return "revoked"
    if tok["consumed_at"]:
        return "consumed"
    if tok["expires_at"] <= now_iso():
        return "expired"
    return "LIVE"


def _client_ip(request: Request) -> str | None:
    """Best-effort signer IP for the evidence chain. Returns None (not a 500) for a
    non-IP host such as Starlette's TestClient 'testclient', so the inet insert is safe.

    Same trusted-proxy rule as the trust page's rate limit (api/core/client_ip.py): the
    left-most X-Forwarded-For value is written by the client, so it is never recorded as the
    signer's address unless FORWARDED_ALLOW_IPS proxies vouch for the chain up to it."""
    cand = client_ip(request) if request.client else None
    try:
        return str(ipaddress.ip_address(cand)) if cand else None
    except ValueError:
        return None


def _bind_token_tenant(token: str) -> None:
    """Public route, no JWT: the token row names the tenant. Resolved through the narrow
    definer function signing_token_tenant(), because signing_tokens is RLS-protected and the
    tenant is not known yet. An unknown token leaves the scope empty, so the lookup below finds
    nothing and the route answers as it always did."""
    with engine.connect() as conn:
        tid = conn.execute(text("SELECT signing_token_tenant(:h)"), {"h": _hash(token)}).scalar()
    set_request_tenant(tid)


def _images_for_token(content: str, token: str) -> str:
    """Point every image src at the token-scoped route, for the logged-out signing page.

    Done here, server-side, rather than in the browser: `Sign.tsx` is built on bare `fetch`
    with no bearer token — deliberately, so a signer needs no account — and the app's normal
    image path is a blob fetch through the axios instance, whose 401 interceptor would bounce
    a signer to the login screen. Rewriting the src means that page needs no image code at
    all: a plain `<img>` on an unauthenticated route just works.

    Only the exact shape `html_sanitize` already accepted is rewritten, so this cannot invent
    a URL that was not in the frozen content.
    """
    return re.sub(r'(?<=src=")/api/documents/images/([0-9a-f-]{36})(?=")',
                  lambda m: f"/api/sign/{token}/images/{m.group(1)}", content)


def _diagram_png(conn, ver) -> str | None:
    """#87: the file id of a DIAGRAM version's exported PNG, the picture a signer is shown in
    place of the scene JSON (which a browser without the canvas cannot draw)."""
    if ver["content_format"] != "DIAGRAM":
        return None
    sn = t("document_version_snapshots")
    return conn.execute(select(sn.c.file_id).where(
        sn.c.document_version_id == ver["id"], sn.c.format == "PNG")).scalar()


def _diagram_fields(conn, ver, token: str) -> dict:
    if ver["content_format"] != "DIAGRAM":
        return {}
    png = _diagram_png(conn, ver)
    label = conn.execute(select(t("document_version_labels").c.label).where(
        t("document_version_labels").c.document_version_id == ver["id"])).scalar()
    return {"content": "", "diagram": {
        "png_url": f"/api/sign/{token}/images/{png}" if png else None, "label": label}}


def _load_attestation(conn, tok):
    """The signature row + its version, document and person, from an ATTEST token."""
    ds, dv, d, ppl = (t("document_signatures"), t("document_versions"),
                      t("documents"), t("people"))
    sig = conn.execute(select(ds).where(ds.c.id == tok["document_signature_id"])).mappings().first()
    ver = conn.execute(select(dv).where(dv.c.id == sig["document_version_id"])).mappings().first()
    doc = conn.execute(select(d).where(d.c.id == ver["document_id"])).mappings().first()
    person = conn.execute(select(ppl).where(ppl.c.id == sig["person_id"])).mappings().first()
    return sig, ver, doc, person


def _load_nda(conn, tok):
    """#33: the access request, the NDA document and its CURRENT published version, from an NDA
    token. Publishing a new NDA version or changing the trust page's NDA revokes live NDA
    tokens (documents.py, trust_center.py), so the current version is the one the link was
    issued for. Refuses (410) once the request is decided or the NDA is no longer configured."""
    tcda, tc, d, dv = (t("trust_center_document_access"), t("trust_center"),
                       t("documents"), t("document_versions"))
    acc = conn.execute(select(tcda).where(
        tcda.c.id == tok["trust_access_id"], tcda.c.tenant_id == tok["tenant_id"])).mappings().first()
    if acc is None or acc["status"] != "REQUESTED" or acc["nda_signature_id"]:
        raise HTTPException(410, "This request has already been dealt with — this link is no "
                                 "longer needed.")
    centre = conn.execute(select(tc).where(tc.c.id == acc["trust_center_id"])).mappings().first()
    nda = conn.execute(select(d).where(
        d.c.id == centre["nda_document_id"], d.c.tenant_id == tok["tenant_id"])).mappings().first() \
        if centre and centre["nda_document_id"] else None
    if nda is None or nda["status"] != "ACTIVE" or not nda["current_published_version_id"]:
        raise HTTPException(410, "This organisation no longer asks for an NDA — this link is "
                                 "not needed.")
    ver = conn.execute(select(dv).where(
        dv.c.id == nda["current_published_version_id"])).mappings().first()
    requested = conn.execute(select(d.c.title).where(d.c.id == acc["document_id"])).scalar()
    org = conn.execute(select(t("tenants").c.name).where(
        t("tenants").c.id == tok["tenant_id"])).scalar()
    return acc, ver, nda, requested, org


def _live_token(conn, token: str):
    st = t("signing_tokens")
    tok = conn.execute(select(st).where(st.c.token_hash == _hash(token))).mappings().first()
    if tok is None:
        raise HTTPException(404, "This signing link is not valid.")
    state = _token_state(tok)
    if state != "LIVE":
        raise HTTPException(410, _GONE.get(state, "This link is no longer valid."))
    if tok["purpose"] not in ("ATTEST", "NDA"):
        raise HTTPException(400, "This link is not a signing link.")
    return tok


@router.get("/{token}")
def sign_page(token: str):
    """What the signing page renders: the document, the consent wording, who's signing.
    Read-only — viewing never consumes the token."""
    _bind_token_tenant(token)
    with engine.connect() as conn:
        tok = _live_token(conn, token)
        if tok["purpose"] == "NDA":
            acc, ver, nda, requested, org = _load_nda(conn, tok)
            return {"kind": "NDA", "document_title": nda["title"],
                    "classification": nda["classification"],
                    "version_label": ver["version_label"],
                    "content": _images_for_token(ver["content"] or "", token),
                    "content_format": ver["content_format"],
                    "consent_text": tok["consent_text"],
                    "signer_name": acc["requester_name"] or "",
                    "signer_email": acc["requester_email"],
                    "company": acc["requester_company"],
                    "organisation": org, "requested_document": requested,
                    **_diagram_fields(conn, ver, token)}
        _sig, ver, doc, person = _load_attestation(conn, tok)
        if ver["status"] != "PUBLISHED":            # a newer version has since superseded this one
            raise HTTPException(410, "This version has been superseded — ask for a fresh signing link.")
        diagram = _diagram_fields(conn, ver, token)
    return {"kind": "ATTEST", "document_title": doc["title"],
            "classification": doc["classification"], "version_label": ver["version_label"],
            # the public page is the second place content is rendered; without the format
            # an HTML version would show its tags as literal text on the attestation screen
            "content": _images_for_token(ver["content"] or "", token),
            "content_format": ver["content_format"],
            "consent_text": tok["consent_text"],
            "signer_name": person["full_name"], "signer_email": person["email"], **diagram}


@router.get("/{token}/images/{file_id}")
def sign_page_image(token: str, file_id: str):
    """One image out of the policy this token is for — to somebody with no account (P6-S5).

    The signing page is deliberately logged out: a field engineer opens a link and reads the
    policy they are being asked to attest to. If its diagrams did not load, they would be
    signing something they cannot see, which defeats the point of the attestation.

    **The `file_id in content` check is the whole security of this route.** Scoping to the
    token's tenant is not enough: without it, any live attestation link becomes a read of
    every document image in the organisation. Requiring the id to appear in THIS version's
    frozen content means the link grants exactly what the signer was already shown, and
    nothing else.

    Read-only, like `sign_page` — looking at a picture must not consume the signature token.
    """
    _bind_token_tenant(token)
    files = t("files")
    with engine.connect() as conn:
        tok = _live_token(conn, token)
        if tok["purpose"] == "NDA":
            _acc, ver, _nda, _req, _org = _load_nda(conn, tok)
        else:
            _sig, ver, _doc, _person = _load_attestation(conn, tok)
        if ver["status"] != "PUBLISHED":
            raise HTTPException(410, "This version has been superseded — ask for a fresh "
                                     "signing link.")
        if not IMG_SRC_RE.match(f"/api/documents/images/{file_id}"):
            raise HTTPException(404, "image not found")
        if f"/api/documents/images/{file_id}" not in (ver["content"] or "") \
                and file_id != _diagram_png(conn, ver):        # #87: a diagram shows its PNG
            raise HTTPException(404, "image not found")
        row = conn.execute(
            select(files.c.storage_key, files.c.mime_type).where(
                files.c.id == file_id, files.c.tenant_id == tok["tenant_id"],
                files.c.purpose == "DOC_IMAGE")).mappings().first()
    if row is None:
        raise HTTPException(404, "image not found")
    path = storage.path_for(row["storage_key"])
    if not path.exists():
        raise HTTPException(410, "image missing from storage")
    # `private`, and short: the token expires, and a shared browser cache must not outlive it.
    return FileResponse(path, media_type=row["mime_type"] or "image/png",
                        headers={"Content-Disposition": 'inline; filename="image"',
                                 "Cache-Control": "private, max-age=300"})


class SignIn(StrictModel):
    signer_name: str
    agree: bool = False


@router.post("/{token}")
def sign_submit(token: str, body: SignIn, request: Request):
    # Strip control chars / NUL / lone surrogates (Postgres text rejects NUL and can't encode
    # a lone surrogate → a crafted name would 500 this public route) and cap the length.
    name = "".join(c for c in (body.signer_name or "") if c.isprintable()).strip()[:200]
    if not name:
        raise HTTPException(400, "Please type your name to sign.")
    if not body.agree:
        raise HTTPException(400, "Please confirm you have read and agree before signing.")
    _bind_token_tenant(token)
    th, now = _hash(token), now_iso()
    st = t("signing_tokens")
    with engine.begin() as conn:
        # Race-free redemption: exactly one caller flips a LIVE token to consumed. A second
        # POST (or a concurrent one) matches no row and falls through to the 410 below.
        tok = conn.execute(text("""
            UPDATE signing_tokens SET consumed_at = :now
             WHERE token_hash = :h AND consumed_at IS NULL AND revoked_at IS NULL
               AND expires_at > :now
            RETURNING *"""), {"now": now, "h": th}).mappings().first()
        if tok is None:
            existing = conn.execute(select(st).where(st.c.token_hash == th)).mappings().first()
            if existing is None:
                raise HTTPException(404, "This signing link is not valid.")
            raise HTTPException(410, _GONE.get(_token_state(existing), "This link is no longer valid."))
        if tok["purpose"] == "NDA":
            nda_result = _sign_nda(conn, tok, name, request, now)
        elif tok["purpose"] != "ATTEST":
            raise HTTPException(400, "This link is not a signing link.")
        else:
            nda_result = None
            sig, ver, doc, person = _load_attestation(conn, tok)
            if ver["status"] != "PUBLISHED":        # backstop: never attest superseded content
                raise HTTPException(410, "This version has been superseded — ask for a fresh signing link.")
            esig_id = str(uuid.uuid4())
            conn.execute(insert(t("electronic_signatures")).values(
                id=esig_id, tenant_id=tok["tenant_id"], signer_person_id=person["id"],
                signer_label=person["email"], signer_name=name, consent_text=tok["consent_text"],
                signer_ip=_client_ip(request), signer_user_agent=request.headers.get("user-agent"),
                file_sha256=ver["content_sha256"], signed_at=now))
            conn.execute(update(t("document_signatures")).where(
                t("document_signatures").c.id == sig["id"]).values(
                state="SIGNED", signed_at=now, e_signature_id=esig_id))
            webhooks.emit(conn, tenant_id=tok["tenant_id"], event_type="document.signed",
                          data={"document_id": ver["document_id"], "version_id": ver["id"],
                                "signature_id": sig["id"], "signed_at": now})
    if nda_result is not None:
        # logged after the commit, like every other route: an entry must not outlive a rollback
        activity.log(tenant_id=tok["tenant_id"], actor_user_id=None, action="trust.nda_signed",
                     entity_type="trust_access", entity_id=nda_result.pop("_access_id"),
                     detail=nda_result.pop("_detail"))
        return nda_result
    return {"signed": True, "document_title": doc["title"],
            "version_label": ver["version_label"], "signed_at": now}


def _sign_nda(conn, tok, name: str, request: Request, now: str) -> dict:
    """#33: an external requester signs the organisation's NDA. No person row: the signature's
    identity is the email the request was made with (signer_label), which the link was sent to.
    Runs inside the redeeming transaction, so a refusal below rolls the token back to live."""
    acc, ver, nda, requested, _org = _load_nda(conn, tok)
    esig_id = str(uuid.uuid4())
    conn.execute(insert(t("electronic_signatures")).values(
        id=esig_id, tenant_id=tok["tenant_id"], signer_person_id=None,
        signer_label=acc["requester_email"], signer_name=name, consent_text=tok["consent_text"],
        signer_ip=_client_ip(request), signer_user_agent=request.headers.get("user-agent"),
        file_sha256=ver["content_sha256"], signed_at=now))
    tcda = t("trust_center_document_access")
    conn.execute(update(tcda).where(tcda.c.id == acc["id"]).values(nda_signature_id=esig_id))
    return {"signed": True, "kind": "NDA", "document_title": nda["title"],
            "version_label": ver["version_label"], "signed_at": now,
            "requested_document": requested, "_access_id": acc["id"],
            "_detail": {"nda_document_id": nda["id"], "version": ver["version_label"]}}
