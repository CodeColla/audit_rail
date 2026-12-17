"""The public trust page and its NDA-gated access requests (#33).

Two routers, deliberately apart:

* ``router`` (``/api/org/trust``) is for staff: the page's settings and the access-request queue.
  Gated on the ``trust_center`` module: ``view`` to look, ``edit`` to change or publish the page,
  ``approve`` to grant, reject or revoke.
* ``public_router`` (``/api/trust``) is the only unauthenticated surface besides signing. Every
  route resolves the tenant FIRST, through a SECURITY DEFINER lookup (``trust_center_tenant`` for
  a published slug, ``trust_access_tenant`` for an access-token hash), binds it as the request's
  tenant scope, and only then reads. An unknown slug and an unpublished one give the same 404.

What the public never gets: database ids (documents are addressed by an HMAC ``ref``), drafts,
archived documents, documents marked NONE, evidence files, or a PRIVATE document's bytes without
a live grant. Only the current published version's stored PDF is ever served.

Flow for a PRIVATE document: the visitor asks (name, company, email) → if the organisation has
an NDA, the visitor signs it by typed name through the signing engine (``/sign/{token}``, token
purpose NDA) → staff grant (optionally with an expiry) or reject → the visitor downloads through
a private access link until it expires or is revoked. Email is optional: when it is off, staff
copy the NDA link and the access link from the queue and send them themselves.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from pydantic import Field
from sqlalchemy import func, insert, select, text, update
from sqlalchemy.exc import IntegrityError

from api.core import activity, mailer, storage, webhooks
from api.core.auth import Principal
from api.core.client_ip import client_ip
from api.core.config import settings, trust_link_secret_problem
from api.core.database import engine, get_conn, set_request_tenant, t
from api.core.logging import logger
from api.core.permissions import require
from api.core.util import IsoDate, StrictModel, now_iso, now_plus_days, today_iso
from api.domain import email_outbox, email_templates

router = APIRouter(prefix="/org/trust", tags=["trust page"])
public_router = APIRouter(prefix="/trust", tags=["trust page (public)"])

NOT_FOUND = "This trust page does not exist."
DOC_NOT_FOUND = "That document is not available on this page."

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,58})[a-z0-9]$")
#: Words a slug may not be, so a page can never look like part of the app.
RESERVED_SLUGS = frozenset({
    "admin", "api", "access", "app", "auth", "login", "logout", "signup", "sign", "trust",
    "auditor", "static", "assets", "www", "help", "support", "settings", "new",
})
EMAIL_RE = re.compile(r"^[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[^@\s<>\"',;]+$")
NDA_LINK_DAYS = 14
MAX_PENDING_PER_PAGE = 200

# ── rate limiting ───────────────────────────────────────────────────────────────────────
# In-process sliding windows: one API process per container in production, so this is the
# whole limit there; with several workers each has its own. The per-page window is the
# backstop a visitor cannot dodge by changing their apparent IP.

REQUEST_LIMIT_PER_IP = (10, 600)        # access requests per client IP per page per 10 min
REQUEST_LIMIT_PER_PAGE = (100, 3600)    # access requests per page per hour, all visitors
READ_LIMIT_PER_IP = (120, 60)           # public page, downloads and access-link reads


class _Windows:
    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, seconds: int) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - seconds:
                q.popleft()
            if len(q) >= limit:
                retry = max(1, int(q[0] + seconds - now) + 1)
                raise HTTPException(429, "Too many requests — please try again later.",
                                    headers={"Retry-After": str(retry)})
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


_windows = _Windows()


def reset_rate_limits() -> None:
    """For tests: forget every window."""
    _windows.reset()


def _ip(request: Request) -> str:
    # Forwarded headers count only from FORWARDED_ALLOW_IPS proxies, read from the right; see
    # api/core/client_ip.py for why a forged left-most X-Forwarded-For can never pick the bucket.
    return client_ip(request)


def _read_limit(request: Request) -> None:
    _windows.hit(f"read:{_ip(request)}", *READ_LIMIT_PER_IP)


# ── helpers ─────────────────────────────────────────────────────────────────────────────

def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


SECRET_MISSING = ("This server cannot publish a trust page yet: TRUST_LINK_SECRET must be set "
                  "(at least 32 random characters, not a placeholder and not the JWT secret). "
                  "Ask whoever runs the server to set it and restart the API; until then the page "
                  "can be saved but not published.")


def link_secret_problem() -> str | None:
    return trust_link_secret_problem(settings.trust_link_secret, settings.jwt_secret)


def doc_ref(tenant_id: str, doc_id: str) -> str:
    """The public handle for a document: stable, unguessable, and not its database id.

    Keyed by TRUST_LINK_SECRET only — never JWT_SECRET, not even as a fallback. Changing the
    secret changes every public document link."""
    if link_secret_problem():
        raise RuntimeError("TRUST_LINK_SECRET is not usable; public document refs are disabled")
    key = hmac.new(settings.trust_link_secret.strip().encode(), b"audit-rail:trust-doc-ref:v1",
                   hashlib.sha256).digest()
    return hmac.new(key, f"{tenant_id}:{doc_id}".encode(), hashlib.sha256).hexdigest()[:24]


def _org_name(conn, tenant_id: str) -> str:
    return conn.execute(select(t("tenants").c.name).where(t("tenants").c.id == tenant_id)).scalar() or ""


def _centre(conn, tenant_id: str):
    tc = t("trust_center")
    return conn.execute(select(tc).where(tc.c.tenant_id == tenant_id)).mappings().first()


def _shared_docs(conn, tenant_id: str, visibilities=("PUBLIC", "PRIVATE")) -> list[dict]:
    """ACTIVE documents with a published version and one of `visibilities`, with that version."""
    d, dv = t("documents"), t("document_versions")
    rows = conn.execute(
        select(d.c.id, d.c.title, d.c.document_type, d.c.trust_visibility,
               dv.c.id.label("version_id"), dv.c.version_label, dv.c.published_at, dv.c.file_id)
        .join(dv, dv.c.id == d.c.current_published_version_id)
        .where(d.c.tenant_id == tenant_id, d.c.status == "ACTIVE",
               d.c.trust_visibility.in_(visibilities), dv.c.status == "PUBLISHED")
        .order_by(d.c.title)).mappings()
    return [dict(r) for r in rows]


def _nda_doc(conn, tenant_id: str, centre) -> dict | None:
    """The trust page's NDA document if a visitor can sign it now (active, published)."""
    if not centre or not centre["nda_document_id"]:
        return None
    d, dv = t("documents"), t("document_versions")
    row = conn.execute(
        select(d.c.id, d.c.title, dv.c.version_label)
        .join(dv, dv.c.id == d.c.current_published_version_id)
        .where(d.c.id == centre["nda_document_id"], d.c.tenant_id == tenant_id,
               d.c.status == "ACTIVE", dv.c.status == "PUBLISHED")).mappings().first()
    return dict(row) if row else None


def _certifications(conn, tenant_id: str) -> list[dict]:
    """Framework name and one status word. No clause detail, no percentages."""
    fw, fc, ccm, c = t("frameworks"), t("framework_clauses"), t("control_clause_map"), t("controls")
    out = []
    for f in conn.execute(select(fw.c.id, fw.c.name).where(fw.c.tenant_id == tenant_id)
                          .order_by(fw.c.name)).mappings():
        total = conn.execute(select(func.count()).select_from(fc).where(
            fc.c.framework_id == f["id"], fc.c.tenant_id == tenant_id)).scalar() or 0
        if not total:
            continue
        covered = conn.execute(
            select(func.count(func.distinct(fc.c.id)))
            .select_from(fc.join(ccm, ccm.c.clause_id == fc.c.id).join(c, c.c.id == ccm.c.control_id))
            .where(fc.c.framework_id == f["id"], ccm.c.tenant_id == tenant_id,
                   c.c.status == "active", c.c.applicability == "applicable")).scalar() or 0
        out.append({"name": f["name"], "status": "Ready" if covered >= total else "In progress"})
    return out


def _stored_pdf(conn, tenant_id: str, doc: dict) -> Response:
    """The PDF rendered when this version was published. Never a draft, never re-rendered."""
    from api.routers.documents import _disposition
    files = t("files")
    key = conn.execute(select(files.c.storage_key).where(
        files.c.id == doc["file_id"], files.c.tenant_id == tenant_id)).scalar() \
        if doc["file_id"] else None
    path = storage.path_for(key) if key else None
    if path is None or not path.exists():
        raise HTTPException(410, "This document's file is missing — please contact the organisation.")
    return Response(path.read_bytes(), media_type="application/pdf", headers={
        "Content-Disposition": _disposition(
            "attachment", f'{doc["title"][:80]} v{doc["version_label"]}.pdf'),
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff"})


def _person_for(conn, user: Principal) -> str | None:
    if not user.user_id:
        return None
    ppl = t("people")
    return conn.execute(select(ppl.c.id).where(
        ppl.c.tenant_id == user.tenant_id, ppl.c.user_id == user.user_id)).scalar()


def _issue_nda_token(conn, *, tenant_id: str, acc: dict, nda: dict, org: str) -> tuple[str, str, str]:
    """Revoke the request's live NDA links and issue a fresh one. Returns (raw, path, expires)."""
    st, now = t("signing_tokens"), now_iso()
    conn.execute(update(st).where(
        st.c.tenant_id == tenant_id, st.c.trust_access_id == acc["id"],
        st.c.consumed_at.is_(None), st.c.revoked_at.is_(None)).values(revoked_at=now))
    company = (acc.get("requester_company") or "").strip()
    consent = (f"I have read {org}'s non-disclosure agreement “{nda['title']}” "
               f"(version {nda['version_label']}) and I agree to be bound by it"
               + (f" on behalf of {company}" if company else "") + ".")
    raw, expires = secrets.token_urlsafe(32), now_plus_days(NDA_LINK_DAYS)
    token_id = str(uuid.uuid4())
    conn.execute(insert(st).values(
        id=token_id, tenant_id=tenant_id, token_hash=_hash(raw), purpose="NDA",
        trust_access_id=acc["id"], sent_to_email=acc["requester_email"], consent_text=consent,
        issued_at=now, expires_at=expires))
    path = f"/sign/{raw}"
    subject, body = email_templates.trust_nda_link(org, acc["document_title"], path)
    email_outbox.enqueue(conn, tenant_id=tenant_id, recipient=acc["requester_email"],
                         subject=subject, body=body, template="trust_nda_link",
                         dedupe_key=f"trust-nda:{token_id}", entity_type="trust_access",
                         entity_id=acc["id"])
    return raw, path, expires


def _issue_access_token(conn, *, tenant_id: str, acc: dict, org: str, slug: str,
                        expires_at: str | None) -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    tcda = t("trust_center_document_access")
    conn.execute(update(tcda).where(tcda.c.id == acc["id"]).values(access_token_hash=_hash(raw)))
    path = f"/trust/{slug}/access/{raw}"
    subject, body = email_templates.trust_access_granted(
        org, acc["document_title"], path, expires_at[:10] if expires_at else None)
    email_outbox.enqueue(conn, tenant_id=tenant_id, recipient=acc["requester_email"],
                         subject=subject, body=body, template="trust_access_granted",
                         dedupe_key=f"trust-access:{acc['id']}:{_hash(raw)[:16]}",
                         entity_type="trust_access", entity_id=acc["id"])
    return raw, path


# ═════════════════════════════════════════════════════════════════════ staff routes

class SettingsIn(StrictModel):
    slug: str = Field(max_length=60)
    headline: str | None = Field(default=None, max_length=200)
    intro_markdown: str | None = Field(default=None, max_length=5000)
    nda_document_id: str | None = None
    is_published: bool = False
    show_certifications: bool = True


def _suggest_slug(tenant_slug: str | None) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", (tenant_slug or "").lower()).strip("-")[:60]
    return s if SLUG_RE.match(s) and s not in RESERVED_SLUGS else ""


@router.get("")
def get_settings(user: Principal = Depends(require("trust_center", "view")),
                 conn=Depends(get_conn)):
    tid = user.tenant_id
    centre = _centre(conn, tid)
    tenants = t("tenants")
    tenant = conn.execute(select(tenants.c.name, tenants.c.slug).where(
        tenants.c.id == tid)).mappings().first()
    if centre:
        conf = {k: centre[k] for k in ("slug", "headline", "intro_markdown", "nda_document_id",
                                       "is_published", "show_certifications")}
    else:
        conf = {"slug": _suggest_slug(tenant["slug"]),
                "headline": f"Security and compliance at {tenant['name']}",
                "intro_markdown": "", "nda_document_id": None, "is_published": False,
                "show_certifications": True}
    published = _shared_docs(conn, tid, ("NONE", "PRIVATE", "PUBLIC"))
    nda_problem = None
    if centre and centre["nda_document_id"] and _nda_doc(conn, tid, centre) is None:
        nda_problem = ("The NDA document is archived or has no published version, so visitors "
                       "cannot sign it. Publish it again or choose another NDA.")
    tcda = t("trust_center_document_access")
    waiting = conn.execute(select(func.count()).select_from(tcda).where(
        tcda.c.tenant_id == tid, tcda.c.status == "REQUESTED")).scalar() or 0
    return {**conf, "exists": centre is not None, "organisation": tenant["name"],
            "documents": [{"id": d["id"], "title": d["title"], "document_type": d["document_type"],
                           "trust_visibility": d["trust_visibility"],
                           "version_label": d["version_label"]} for d in published],
            "nda_candidates": [{"id": d["id"], "title": d["title"],
                                "version_label": d["version_label"]} for d in published],
            "nda_problem": nda_problem, "waiting": waiting,
            "mail_enabled": mailer.is_configured(),
            "publish_blocked": SECRET_MISSING if link_secret_problem() else None}


@router.put("")
def save_settings(body: SettingsIn, user: Principal = Depends(require("trust_center", "edit"))):
    slug = body.slug.strip().lower()
    if not SLUG_RE.match(slug):
        raise HTTPException(400, "The public address must be 3–60 characters: lowercase letters, "
                                 "digits and hyphens, not starting or ending with a hyphen.")
    if slug in RESERVED_SLUGS:
        raise HTTPException(400, f"“{slug}” is reserved — choose another address.")
    if body.is_published and link_secret_problem():
        raise HTTPException(409, SECRET_MISSING)
    headline = (body.headline or "").strip() or None
    intro = (body.intro_markdown or "").strip() or None
    tid, now = user.tenant_id, now_iso()
    tc, st = t("trust_center"), t("signing_tokens")
    try:
        with engine.begin() as conn:
            if body.nda_document_id:
                d = t("documents")
                nda = conn.execute(select(d.c.status, d.c.current_published_version_id).where(
                    d.c.id == body.nda_document_id, d.c.tenant_id == tid)).mappings().first()
                if nda is None:
                    raise HTTPException(400, "The NDA must be a document in this organisation.")
                if nda["status"] != "ACTIVE" or not nda["current_published_version_id"]:
                    raise HTTPException(400, "The NDA must be an active document with a published "
                                             "version, so visitors sign approved text.")
            old = _centre(conn, tid)
            vals = {"slug": slug, "headline": headline, "intro_markdown": intro,
                    "nda_document_id": body.nda_document_id or None,
                    "is_published": body.is_published,
                    "show_certifications": body.show_certifications, "updated_at": now}
            if old is None:
                conn.execute(insert(tc).values(id=str(uuid.uuid4()), tenant_id=tid,
                                               created_at=now, **vals))
            else:
                conn.execute(update(tc).where(tc.c.id == old["id"]).values(**vals))
            nda_changed = (old["nda_document_id"] if old else None) != vals["nda_document_id"]
            if nda_changed:
                # A link issued for the old NDA (or for none) must not be signed now.
                conn.execute(update(st).where(
                    st.c.tenant_id == tid, st.c.purpose == "NDA",
                    st.c.consumed_at.is_(None), st.c.revoked_at.is_(None)).values(revoked_at=now))
    except IntegrityError as e:
        if "slug" in str(getattr(e, "orig", e)):
            raise HTTPException(409, "That public address is already taken — choose another.")
        logger.error(f"trust settings save failed for tenant {tid}: {e}")
        raise HTTPException(500, "Could not save the trust page — try again.")
    was_published = bool(old and old["is_published"])
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="trust.settings_updated",
                 entity_type="trust_center", entity_id=tid,
                 detail={"slug": slug, "nda_document_id": vals["nda_document_id"],
                         "show_certifications": body.show_certifications})
    if body.is_published != was_published:
        activity.log(tenant_id=tid, actor_user_id=user.user_id,
                     action="trust.published" if body.is_published else "trust.unpublished",
                     entity_type="trust_center", entity_id=tid, detail={"slug": slug})
    return {"ok": True, "slug": slug, "public_path": f"/trust/{slug}"}


def _request_rows(conn, tid: str, status: str | None = None, request_id: str | None = None):
    tcda, d, es, st = (t("trust_center_document_access"), t("documents"),
                       t("electronic_signatures"), t("signing_tokens"))
    stmt = (select(tcda, d.c.title.label("document_title"), es.c.signed_at.label("nda_signed_at"),
                   es.c.signer_name.label("nda_signer_name"))
            .join(d, d.c.id == tcda.c.document_id)
            .outerjoin(es, es.c.id == tcda.c.nda_signature_id)
            .where(tcda.c.tenant_id == tid))
    if status:
        stmt = stmt.where(tcda.c.status == status)
    if request_id:
        stmt = stmt.where(tcda.c.id == request_id)
    rows = [dict(r) for r in conn.execute(stmt.order_by(tcda.c.created_at.desc())).mappings()]
    now = now_iso()
    live = set(conn.execute(select(st.c.trust_access_id).where(
        st.c.tenant_id == tid, st.c.purpose == "NDA", st.c.consumed_at.is_(None),
        st.c.revoked_at.is_(None), st.c.expires_at > now)).scalars())
    for r in rows:
        r["nda_link_live"] = r["id"] in live
        r["expired"] = bool(r["status"] == "GRANTED" and r["expires_at"] and r["expires_at"] <= now)
        r["has_access_link"] = bool(r.pop("access_token_hash"))
    return rows


def _one_request(conn, tid: str, request_id: str, lock: bool = False) -> dict:
    tcda, d = t("trust_center_document_access"), t("documents")
    stmt = (select(tcda, d.c.title.label("document_title"))
            .join(d, d.c.id == tcda.c.document_id)
            .where(tcda.c.id == request_id, tcda.c.tenant_id == tid))
    if lock:
        stmt = stmt.with_for_update(of=tcda)
    row = conn.execute(stmt).mappings().first()
    if row is None:
        raise HTTPException(404, "access request not found")
    return dict(row)


@router.get("/requests")
def list_requests(status: str | None = Query(None, pattern="^(REQUESTED|GRANTED|REJECTED|REVOKED)$"),
                  user: Principal = Depends(require("trust_center", "view")),
                  conn=Depends(get_conn)):
    centre = _centre(conn, user.tenant_id)
    rows = _request_rows(conn, user.tenant_id, status)
    nda_configured = bool(centre and centre["nda_document_id"])
    for r in rows:
        r["nda_state"] = ("signed" if r["nda_signature_id"]
                          else "not_signed" if nda_configured else "not_required")
    tcda = t("trust_center_document_access")
    counts = dict(conn.execute(select(tcda.c.status, func.count()).where(
        tcda.c.tenant_id == user.tenant_id).group_by(tcda.c.status)).all())
    return {"requests": rows, "counts": counts, "nda_configured": nda_configured,
            "mail_enabled": mailer.is_configured()}


@router.post("/requests/{request_id}/nda-link")
def nda_link(request_id: str, background: BackgroundTasks,
             user: Principal = Depends(require("trust_center", "approve"))):
    """Issue a fresh NDA signing link for one request and show it ONCE, for staff to send when
    mail is off. Older links for the request stop working."""
    tid = user.tenant_id
    with engine.begin() as conn:
        acc = _one_request(conn, tid, request_id, lock=True)
        centre = _centre(conn, tid)
        nda = _nda_doc(conn, tid, centre)
        if nda is None:
            raise HTTPException(400, "This organisation has no NDA that can be signed. Choose a "
                                     "published NDA in the trust page settings first.")
        if acc["status"] != "REQUESTED":
            raise HTTPException(409, "Only an open request needs an NDA link.")
        if acc["nda_signature_id"]:
            raise HTTPException(409, "The requester has already signed the NDA.")
        _raw, path, expires = _issue_nda_token(conn, tenant_id=tid, acc=acc, nda=nda,
                                               org=_org_name(conn, tid))
    background.add_task(email_outbox.dispatch_pending)
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="trust.nda_link_issued",
                 entity_type="trust_access", entity_id=request_id, detail={"expires_at": expires})
    return {"sign_path": path, "expires_at": expires, "mailed": mailer.is_configured()}


class GrantIn(StrictModel):
    expires_on: IsoDate = None


@router.post("/requests/{request_id}/grant")
def grant(request_id: str, body: GrantIn, background: BackgroundTasks,
          user: Principal = Depends(require("trust_center", "approve"))):
    tid, now = user.tenant_id, now_iso()
    expires_at = None
    if body.expires_on:
        day = body.expires_on[:10]
        if day < today_iso():
            raise HTTPException(400, "The expiry date must be today or later.")
        expires_at = f"{day}T23:59:59Z"
    tcda = t("trust_center_document_access")
    try:
        with engine.begin() as conn:
            acc = _one_request(conn, tid, request_id, lock=True)
            if acc["status"] != "REQUESTED":
                raise HTTPException(409, f"This request is {acc['status'].lower()}; only an open "
                                         "request can be granted.")
            centre = _centre(conn, tid)
            if centre is None:
                raise HTTPException(409, "Set up the trust page first.")
            if centre["nda_document_id"] and not acc["nda_signature_id"]:
                raise HTTPException(409, "The requester has not signed the NDA yet. Send them the "
                                         "NDA link and grant once they have signed.")
            conn.execute(update(tcda).where(tcda.c.id == request_id).values(
                status="GRANTED", granted_at=now, granted_by_person_id=_person_for(conn, user),
                expires_at=expires_at, watermark_email=acc["requester_email"]))
            _raw, path = _issue_access_token(conn, tenant_id=tid, acc=acc,
                                             org=_org_name(conn, tid), slug=centre["slug"],
                                             expires_at=expires_at)
            webhooks.emit(conn, tenant_id=tid, event_type="trust_access.granted",
                          data={"request_id": request_id, "document_id": acc["document_id"],
                                "status": "GRANTED", "expires_at": expires_at})
    except IntegrityError as e:
        if "tcda_grant_needs_nda" in str(getattr(e, "orig", e)):
            raise HTTPException(409, "The requester has not signed the NDA yet.")
        logger.error(f"trust grant failed for {request_id}: {e}")
        raise HTTPException(500, "Could not grant access — try again.")
    background.add_task(email_outbox.dispatch_pending)
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="trust.access_granted",
                 entity_type="trust_access", entity_id=request_id,
                 detail={"document_id": acc["document_id"], "expires_at": expires_at})
    return {"ok": True, "access_path": path, "expires_at": expires_at,
            "mailed": mailer.is_configured()}


class RejectIn(StrictModel):
    reason: str = Field(min_length=1, max_length=500)


@router.post("/requests/{request_id}/reject")
def reject(request_id: str, body: RejectIn,
           user: Principal = Depends(require("trust_center", "approve"))):
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(400, "Give a reason for rejecting the request.")
    tid, now = user.tenant_id, now_iso()
    tcda, st = t("trust_center_document_access"), t("signing_tokens")
    with engine.begin() as conn:
        acc = _one_request(conn, tid, request_id, lock=True)
        if acc["status"] != "REQUESTED":
            raise HTTPException(409, "Only an open request can be rejected.")
        conn.execute(update(tcda).where(tcda.c.id == request_id).values(
            status="REJECTED", rejected_reason=reason))
        conn.execute(update(st).where(
            st.c.tenant_id == tid, st.c.trust_access_id == request_id,
            st.c.consumed_at.is_(None), st.c.revoked_at.is_(None)).values(revoked_at=now))
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="trust.access_rejected",
                 entity_type="trust_access", entity_id=request_id,
                 detail={"document_id": acc["document_id"], "reason": reason})
    return {"ok": True}


@router.post("/requests/{request_id}/revoke")
def revoke(request_id: str, user: Principal = Depends(require("trust_center", "approve"))):
    tid, now = user.tenant_id, now_iso()
    tcda = t("trust_center_document_access")
    with engine.begin() as conn:
        acc = _one_request(conn, tid, request_id, lock=True)
        if acc["status"] != "GRANTED":
            raise HTTPException(409, "Only granted access can be revoked.")
        conn.execute(update(tcda).where(tcda.c.id == request_id).values(
            status="REVOKED", revoked_at=now))
        webhooks.emit(conn, tenant_id=tid, event_type="trust_access.revoked",
                      data={"request_id": request_id, "document_id": acc["document_id"],
                            "status": "REVOKED"})
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="trust.access_revoked",
                 entity_type="trust_access", entity_id=request_id,
                 detail={"document_id": acc["document_id"]})
    return {"ok": True}


@router.post("/requests/{request_id}/access-link")
def rotate_access_link(request_id: str, background: BackgroundTasks,
                       user: Principal = Depends(require("trust_center", "approve"))):
    """A new private link for a granted request (the old one stops working). The raw value is
    stored nowhere, so this is also how staff get a link to copy after the first one is gone."""
    tid = user.tenant_id
    with engine.begin() as conn:
        acc = _one_request(conn, tid, request_id, lock=True)
        if acc["status"] != "GRANTED":
            raise HTTPException(409, "Only granted access has a link.")
        if acc["expires_at"] and acc["expires_at"] <= now_iso():
            raise HTTPException(409, "This grant has expired. Ask the requester to request again.")
        centre = _centre(conn, tid)
        _raw, path = _issue_access_token(conn, tenant_id=tid, acc=acc, org=_org_name(conn, tid),
                                         slug=centre["slug"], expires_at=acc["expires_at"])
    background.add_task(email_outbox.dispatch_pending)
    activity.log(tenant_id=tid, actor_user_id=user.user_id, action="trust.access_link_rotated",
                 entity_type="trust_access", entity_id=request_id)
    return {"access_path": path, "expires_at": acc["expires_at"], "mailed": mailer.is_configured()}


# ═════════════════════════════════════════════════════════════════════ public routes

def _bind_slug(slug: str) -> str:
    """Resolve a PUBLISHED slug to its tenant and bind it as this request's scope, or 404.

    Without a usable TRUST_LINK_SECRET every page answers as if unpublished, before any ref
    could be computed."""
    if link_secret_problem() or not SLUG_RE.match(slug or ""):
        raise HTTPException(404, NOT_FOUND)
    with engine.connect() as conn:
        tid = conn.execute(text("SELECT trust_center_tenant(:s)"), {"s": slug}).scalar()
    if not tid:
        raise HTTPException(404, NOT_FOUND)
    set_request_tenant(tid)
    return tid


def _find_ref(docs: list[dict], tid: str, ref: str) -> dict:
    for d in docs:
        if hmac.compare_digest(doc_ref(tid, d["id"]), ref or ""):
            return d
    raise HTTPException(404, DOC_NOT_FOUND)


@public_router.get("/{slug}")
def public_page(slug: str, request: Request):
    _read_limit(request)
    tid = _bind_slug(slug)
    with engine.connect() as conn:
        centre = _centre(conn, tid)
        if centre is None or not centre["is_published"]:
            raise HTTPException(404, NOT_FOUND)
        docs = _shared_docs(conn, tid)
        certs = _certifications(conn, tid) if centre["show_certifications"] else []
        org = _org_name(conn, tid)
    return {
        "organisation": org, "slug": centre["slug"],
        "headline": centre["headline"], "intro_markdown": centre["intro_markdown"],
        "nda_required": bool(centre["nda_document_id"]),
        "certifications": certs,
        "public_documents": [
            {"ref": doc_ref(tid, d["id"]), "title": d["title"], "document_type": d["document_type"],
             "version_label": d["version_label"], "published_on": (d["published_at"] or "")[:10]}
            for d in docs if d["trust_visibility"] == "PUBLIC"],
        "private_documents": [
            {"ref": doc_ref(tid, d["id"]), "title": d["title"], "document_type": d["document_type"]}
            for d in docs if d["trust_visibility"] == "PRIVATE"],
    }


@public_router.get("/{slug}/documents/{ref}/download")
def public_download(slug: str, ref: str, request: Request):
    _read_limit(request)
    tid = _bind_slug(slug)
    with engine.connect() as conn:
        doc = _find_ref(_shared_docs(conn, tid, ("PUBLIC",)), tid, ref)
        resp = _stored_pdf(conn, tid, doc)
    activity.log(tenant_id=tid, actor_user_id=None, action="trust.document_downloaded",
                 entity_type="document", entity_id=doc["id"],
                 detail={"visibility": "PUBLIC", "version": doc["version_label"]})
    return resp


class AccessRequestIn(StrictModel):
    document_ref: str = Field(max_length=64)
    name: str = Field(max_length=120)
    company: str | None = Field(default=None, max_length=160)
    email: str = Field(max_length=254)


def _clean_text(v: str | None, cap: int) -> str:
    # Same rule as the signing page: no control characters or lone surrogates on a public route.
    return "".join(c for c in (v or "") if c.isprintable()).strip()[:cap]


@public_router.post("/{slug}/requests", status_code=202)
def request_access(slug: str, body: AccessRequestIn, request: Request,
                   background: BackgroundTasks):
    """Ask for one PRIVATE document. Always the same 202 for a valid request, including a repeat
    of one still open or granted, so the answer never says who else has asked."""
    name = _clean_text(body.name, 120)
    company = _clean_text(body.company, 160) or None
    email = _clean_text(body.email, 254).lower()
    if not name:
        raise HTTPException(400, "Please give your name.")
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Please give a valid work email address.")
    _windows.hit(f"req:{_ip(request)}:{slug}", *REQUEST_LIMIT_PER_IP)
    tid = _bind_slug(slug)
    _windows.hit(f"req-page:{slug}", *REQUEST_LIMIT_PER_PAGE)
    tcda = t("trust_center_document_access")
    created = None
    try:
        with engine.begin() as conn:
            centre = _centre(conn, tid)
            if centre is None or not centre["is_published"]:
                raise HTTPException(404, NOT_FOUND)
            doc = _find_ref(_shared_docs(conn, tid, ("PRIVATE",)), tid, body.document_ref)
            nda = _nda_doc(conn, tid, centre)
            live = conn.execute(select(tcda.c.id).where(
                tcda.c.tenant_id == tid, tcda.c.document_id == doc["id"],
                tcda.c.requester_email == email,
                tcda.c.status.in_(("REQUESTED", "GRANTED")))).first()
            if live is None:
                pending = conn.execute(select(func.count()).select_from(tcda).where(
                    tcda.c.tenant_id == tid, tcda.c.trust_center_id == centre["id"],
                    tcda.c.status == "REQUESTED")).scalar() or 0
                if pending >= MAX_PENDING_PER_PAGE:
                    raise HTTPException(429, "This page has too many open requests — please try "
                                             "again later.")
                created = str(uuid.uuid4())
                now = now_iso()
                conn.execute(insert(tcda).values(
                    id=created, tenant_id=tid, trust_center_id=centre["id"],
                    document_id=doc["id"], requester_email=email, requester_name=name,
                    requester_company=company, status="REQUESTED", created_at=now,
                    updated_at=now))
                if nda is not None and mailer.is_configured():
                    _issue_nda_token(conn, tenant_id=tid, acc={
                        "id": created, "requester_email": email, "requester_company": company,
                        "document_title": doc["title"]}, nda=nda, org=_org_name(conn, tid))
                webhooks.emit(conn, tenant_id=tid, event_type="trust_access.requested",
                              data={"request_id": created, "document_id": doc["id"],
                                    "status": "REQUESTED"})
    except IntegrityError:
        created = None          # a concurrent identical request won the unique index; same 202
    if created:
        background.add_task(email_outbox.dispatch_pending)
        activity.log(tenant_id=tid, actor_user_id=None, action="trust.access_requested",
                     entity_type="trust_access", entity_id=created,
                     detail={"document_id": doc["id"]})
    return {"received": True, "nda_required": bool(centre["nda_document_id"]),
            "mail_enabled": mailer.is_configured()}


def _bind_access(token: str) -> str:
    # Same rule as _bind_slug: with no usable TRUST_LINK_SECRET the trust page is unpublished.
    if link_secret_problem():
        raise HTTPException(404, "This access link is not valid.")
    with engine.connect() as conn:
        tid = conn.execute(text("SELECT trust_access_tenant(:h)"), {"h": _hash(token)}).scalar()
    if not tid:
        raise HTTPException(404, "This access link is not valid.")
    set_request_tenant(tid)
    return tid


def _live_grant(conn, tid: str, token: str) -> tuple[dict, dict, dict]:
    """The grant behind an access link, if it may be used right now; else 404/410 with why."""
    tcda = t("trust_center_document_access")
    acc = conn.execute(select(tcda).where(
        tcda.c.tenant_id == tid, tcda.c.access_token_hash == _hash(token))).mappings().first()
    if acc is None:
        raise HTTPException(404, "This access link is not valid.")
    centre = _centre(conn, tid)
    if centre is None or not centre["is_published"] or centre["id"] != acc["trust_center_id"]:
        raise HTTPException(404, "This access link is not valid.")
    if acc["status"] == "REVOKED":
        raise HTTPException(410, "Access to this document has been withdrawn.")
    if acc["status"] != "GRANTED":
        raise HTTPException(404, "This access link is not valid.")
    if acc["expires_at"] and acc["expires_at"] <= now_iso():
        raise HTTPException(410, "This access link has expired. Request access again from the "
                                 "trust page.")
    docs = [d for d in _shared_docs(conn, tid) if d["id"] == acc["document_id"]]
    if not docs:
        raise HTTPException(410, "This document is no longer shared.")
    return dict(acc), centre, docs[0]


@public_router.get("/access/{token}")
def access_info(token: str, request: Request):
    _read_limit(request)
    tid = _bind_access(token)
    with engine.connect() as conn:
        acc, centre, doc = _live_grant(conn, tid, token)
        org = _org_name(conn, tid)
    return {"organisation": org, "slug": centre["slug"], "document_title": doc["title"],
            "version_label": doc["version_label"], "expires_at": acc["expires_at"],
            "requester_name": acc["requester_name"]}


@public_router.get("/access/{token}/download")
def access_download(token: str, request: Request):
    _read_limit(request)
    tid = _bind_access(token)
    tcda = t("trust_center_document_access")
    with engine.begin() as conn:
        acc, _centre_row, doc = _live_grant(conn, tid, token)
        resp = _stored_pdf(conn, tid, doc)
        conn.execute(update(tcda).where(tcda.c.id == acc["id"]).values(
            download_count=tcda.c.download_count + 1, last_downloaded_at=now_iso()))
    activity.log(tenant_id=tid, actor_user_id=None, action="trust.document_downloaded",
                 entity_type="document", entity_id=doc["id"],
                 detail={"visibility": "PRIVATE", "request_id": acc["id"],
                         "version": doc["version_label"]})
    return resp
