"""Test-only hooks for the Playwright suite.

NOT MOUNTED unless the environment sets `E2E_TEST_HOOKS=1`, which only
`webui/playwright.config.ts` does. There is no way to reach these in dev or production —
`api/main.py` never imports the router otherwise.

They exist because a few states are unreachable from a browser: you cannot make a password
30 days old by clicking. Everything here still requires a valid session and only ever
touches the CALLER's own rows.
"""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text

from api.core.auth import Principal, get_current_user
from api.core.database import engine
from api.core.util import StrictModel

router = APIRouter(prefix="/e2e", tags=["e2e-hooks"])


@router.post("/age-password")
def age_password(days: int = 31, user: Principal = Depends(get_current_user)):
    """Backdate the caller's current password so the 30-day expiry has elapsed."""
    when = (dt.date.today() - dt.timedelta(days=days)).isoformat() + "T00:00:00Z"
    with engine.begin() as conn:
        conn.execute(text("UPDATE user_password_history SET changed_at = :d "
                          "WHERE user_id = :u AND level = 0"),
                     {"d": when, "u": user.user_id})
    return {"ok": True, "changed_at": when}


class MakeMemberIn(StrictModel):
    email: str
    full_name: str
    role_name: str
    password: str


@router.post("/make-member", status_code=201)
def make_member(body: MakeMemberIn, user: Principal = Depends(get_current_user)):
    """Add a login with a given role to the CALLER'S organisation.

    Stands in for the People invite UI, which lands in a later sprint — without it a browser
    test cannot produce a non-admin session to check permission gating against.
    """
    from api.domain.passwords import set_password

    with engine.begin() as conn:
        rid = conn.execute(text("SELECT id FROM roles WHERE tenant_id=:t AND name=:n"),
                           {"t": user.tenant_id, "n": body.role_name}).scalar()
        if rid is None:
            raise HTTPException(400, f"no role named {body.role_name!r} in this organisation")
        uid = str(uuid.uuid4())
        conn.execute(text("INSERT INTO users (id,email,full_name,auth_provider,"
                          "is_platform_admin,status) VALUES (:i,:e,:f,'local',0,'active')"),
                     {"i": uid, "e": body.email.lower().strip(), "f": body.full_name})
        conn.execute(text("INSERT INTO tenant_members (id,tenant_id,user_id,role,role_id) "
                          "VALUES (:i,:t,:u,'member',:r)"),
                     {"i": str(uuid.uuid4()), "t": user.tenant_id, "u": uid, "r": rid})
        set_password(conn, uid, body.password)
    return {"user_id": uid}


class SetNdaIn(StrictModel):
    document_id: str


@router.post("/set-nda-document")
def set_nda_document(body: SetNdaIn, user: Principal = Depends(get_current_user)):
    """Mark a document as the caller's tenant NDA — Trust Center has no UI/API of its own
    yet (schema-only, a later sprint), but issue #13's document hard-delete needs a real,
    reachable blocker to test against. Upserts the tenant's one trust_center row."""
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO trust_center (id, tenant_id, slug, nda_document_id) "
            "VALUES (:i, :t, :s, :d) "
            "ON CONFLICT (tenant_id) DO UPDATE SET nda_document_id = :d"),
            {"i": str(uuid.uuid4()), "t": user.tenant_id, "s": f"trust-{user.tenant_id}",
             "d": body.document_id})
    return {"ok": True}


# ── #93: a fake bundled VAPT runner ─────────────────────────────────────────────────────
# The e2e stack has no audit-rail-vapt container. This swaps the runner client's transport for
# an in-process fake with a six-template catalogue, so the custom-scope picker, its count and
# the scope on a scan can be driven in a browser. It never scans anything: jobs stay RUNNING.

_FAKE_TEMPLATES = [
    {"id": "CVE-2021-41773", "name": "Apache 2.4.49 path traversal", "severity": "critical",
     "tags": ["cve", "cve2021", "apache"], "category": "http/cves", "protocols": ["http"]},
    {"id": "exposed-git", "name": "Exposed .git directory", "severity": "medium",
     "tags": ["exposure", "git"], "category": "http/exposures", "protocols": ["http"]},
    {"id": "grafana-panel", "name": "Grafana login panel", "severity": "info",
     "tags": ["panel", "grafana"], "category": "http/exposed-panels", "protocols": ["http"]},
    {"id": "tls-version", "name": "TLS version", "severity": "info", "tags": ["ssl", "tls"],
     "category": "ssl", "protocols": ["ssl"]},
    {"id": "weak-cipher-suites", "name": "Weak cipher suites", "severity": "low",
     "tags": ["ssl", "tls"], "category": "ssl", "protocols": ["ssl"]},
    {"id": "ssh-detect", "name": "SSH service detection", "severity": "info",
     "tags": ["network", "ssh"], "category": "network/detection", "protocols": ["network"]},
]
_FAKE_VERSION = "e2e-1"


def _fake_runner():
    import httpx
    import json as _json

    tokens: set[str] = set()
    jobs: dict[str, dict] = {}
    by_id = {x["id"]: dict(x, description="") for x in _FAKE_TEMPLATES}

    def resolve(scope):
        if not isinstance(scope, dict):
            raise ValueError("a CUSTOM job needs a scope object")
        unknown = [i for i in scope.get("template_ids") or [] if i not in by_id]
        if unknown:
            raise ValueError(f"{len(unknown)} unknown template id(s): {', '.join(unknown[:10])}")
        tags, cats, sevs = (set(scope.get(k) or []) for k in ("tags", "categories", "severities"))
        chosen = {i: by_id[i] for i in scope.get("template_ids") or []}
        if tags or cats or sevs:
            for t in by_id.values():
                if (tags or cats) and not (tags & set(t["tags"]) or t["category"] in cats):
                    continue
                if sevs and t["severity"] not in sevs:
                    continue
                chosen[t["id"]] = t
        if not chosen:
            raise ValueError("the selection matches no template")
        return {"resolved": len(chosen), "index_version": _FAKE_VERSION,
                "network": any("network" in t["protocols"] for t in chosen.values())}

    def handle(request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        if path == "/v1/pair":
            tok = uuid.uuid4().hex
            tokens.add(tok)
            return httpx.Response(201, json={"token": tok})
        if request.headers.get("Authorization", "")[7:] not in tokens:
            return httpx.Response(401, json={"error": "unauthorised"})
        if path == "/v1/health":
            return httpx.Response(200, json={"status": "ok", "versions": {
                "nuclei": "e2e", "nuclei_templates": _FAKE_VERSION}})
        if path == "/v1/templates/facets":
            def count(key):
                out: dict[str, int] = {}
                for t in by_id.values():
                    for v in (t[key] if isinstance(t[key], list) else [t[key]]):
                        out[v] = out.get(v, 0) + 1
                return out
            return httpx.Response(200, json={
                "index_version": _FAKE_VERSION, "total": len(by_id), "unsafe_tags": [
                    "intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force"],
                "tags": [{"tag": k, "count": n} for k, n in sorted(count("tags").items())],
                "categories": [{"category": k, "count": n} for k, n in sorted(count("category").items())],
                "severities": [{"severity": k, "count": count("severity").get(k, 0)}
                               for k in ("info", "low", "medium", "high", "critical")],
                "excluded": []})
        if path == "/v1/templates":
            p = request.url.params
            items = [t for t in by_id.values()
                     if (not p.get("tags") or p["tags"] in t["tags"])
                     and (not p.get("category") or p["category"] == t["category"])
                     and (not p.get("severity") or p["severity"] == t["severity"])
                     and (not p.get("q") or p["q"].lower() in (t["id"] + " " + t["name"]).lower())]
            off, lim = int(p.get("offset") or 0), int(p.get("limit") or 50)
            return httpx.Response(200, json={"index_version": _FAKE_VERSION, "total": len(items),
                                             "offset": off, "limit": lim, "items": items[off:off + lim]})
        body = _json.loads(request.content or b"{}")
        try:
            if path == "/v1/templates/resolve":
                return httpx.Response(200, json=resolve(body.get("scope")))
            if path == "/v1/jobs" and method == "POST":
                jid = str(uuid.uuid4())
                jobs[jid] = {"status": "RUNNING"}
                out = {"id": jid, "status": "QUEUED"}
                if body.get("profile") == "CUSTOM":
                    out["scope"] = resolve(body.get("scope"))
                return httpx.Response(201, json=out)
        except ValueError as e:
            return httpx.Response(400, json={"error": str(e)})
        parts = path.strip("/").split("/")
        job = jobs.get(parts[2]) if len(parts) >= 3 else None
        if job is None:
            return httpx.Response(404, json={"error": "no such job"})
        if len(parts) == 4 and parts[3] == "cancel":
            job["status"] = "CANCELLED"
        return httpx.Response(200, json={"status": job["status"], "progress": 10, "error": None})

    return handle


@router.post("/fake-vapt-runner")
def fake_vapt_runner(user: Principal = Depends(get_current_user)):
    """Point the API at the in-process fake runner (process-wide, for the e2e stack only)."""
    import httpx
    from api.core.config import settings
    from api.domain import vapt_scope
    from api.integrations import vapt_runner

    settings.vapt_runner_url = "http://audit-rail-vapt:8000"
    settings.vapt_pairing_key = settings.vapt_pairing_key or "e2e-fake-pairing-key"
    if not getattr(vapt_runner.TRANSPORT, "_auditrail_e2e_fake", False):
        transport = httpx.MockTransport(_fake_runner())
        transport._auditrail_e2e_fake = True
        vapt_runner.TRANSPORT = transport
    vapt_scope.clear_cache()
    return {"ok": True}


# ── #97: hosts for Security → Servers ───────────────────────────────────────────────────
# The e2e stack has no Fleet. This files three hosts under an external "fleet" connection of
# the caller's organisation, exactly as a sync would (detected kinds included), so the
# Server / Workstation chips, the type override and "Create & link asset" can be driven.

_E2E_HOSTS = [("e2e-web-01", "ubuntu", "Ubuntu 22.04.4 LTS", "10.20.0.11"),
              ("e2e-win-srv", "windows", "Microsoft Windows Server 2022", "10.20.0.12"),
              ("e2e-mac-01", "darwin", "macOS 14.6", "10.20.0.13")]


@router.post("/seed-hosts")
def seed_hosts(user: Principal = Depends(get_current_user)):
    from api.domain import host_kinds
    cid = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO connectors (id, tenant_id, connector_type, name, status) "
                          "VALUES (:i, :t, 'fleet', :n, 'ACTIVE')"),
                     {"i": cid, "t": user.tenant_id, "n": f"E2E Fleet {cid[:6]}"})
        for n, (name, platform, os_version, ip) in enumerate(_E2E_HOSTS, 1):
            conn.execute(text(
                "INSERT INTO integration_hosts (tenant_id, connector_id, source_type, external_id, "
                "host_kind, hostname, ip_addresses, os_name, os_version, platform, agent_name, "
                "agent_version, status, first_seen_at, last_seen_at) VALUES (:t, :c, 'fleet', :e, "
                ":k, :h, ARRAY[:ip], :osn, :osv, :p, 'orbit', '1.65.0', 'ONLINE', now_iso(), now_iso())"),
                {"t": user.tenant_id, "c": cid, "e": str(n), "k": host_kinds.detect(platform, os_version),
                 "h": name, "ip": ip, "osn": os_version.rsplit(" ", 1)[0], "osv": os_version,
                 "p": platform})
    return {"connector_id": cid, "hosts": [h[0] for h in _E2E_HOSTS]}
