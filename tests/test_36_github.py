"""#36 — the GitHub connector against recorded-shape fixtures (httpx.MockTransport). No network.

Covers owner vs non-owner tokens, 2FA required or not, protected / unprotected / ruleset
default branches, Link pagination, SAML SSO, GitHub App auth, 401/403/429 error kinds and the
end-to-end path through the API and engine.
"""

import json

import httpx
import pytest
from loguru import logger

from api.integrations.base import ConnectorError, SyncContext
from api.integrations.connectors import github
from api.integrations.http import IntegrationHttp, parse_link_header

API = "https://api.github.com"
TOKEN = "github_pat_11AAAAAAA0fixtureTOKENvalue1234567890"


def _user(login, uid):
    return {"login": login, "id": uid, "type": "User", "site_admin": False,
            "avatar_url": f"https://avatars.example/{uid}"}


class FakeGitHub:
    """A small, stateful GitHub. Tweak the attributes per test."""

    def __init__(self, *, owner=True, two_factor=True, saml=True):
        self.owner, self.two_factor, self.saml = owner, two_factor, saml
        self.requests: list[httpx.Request] = []
        self.fail: dict[str, httpx.Response] = {}
        self.protection_status: dict[str, int] = {}
        self.link_base = API

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, q = request.url.path, dict(request.url.params)
        if path in self.fail:
            return self.fail[path]
        if path == "/orgs/acme":
            org = {"login": "acme", "id": 1, "plan": {"name": "enterprise"},
                   "default_repository_permission": "read",
                   "members_can_create_repositories": False}
            if self.owner:
                org["two_factor_requirement_enabled"] = self.two_factor
            return httpx.Response(200, json=org)
        if path == "/orgs/acme/members":
            if q.get("filter") == "2fa_disabled":
                return httpx.Response(200, json=[_user("bob", 2)])
            if q.get("role") == "admin":
                return httpx.Response(200, json=[_user("alice", 1)])
            if q.get("role") == "member" and q.get("page") != "2":
                return httpx.Response(200, json=[_user("bob", 2)], headers={
                    "link": f'<{self.link_base}/orgs/acme/members?role=member&per_page=100&page=2>; '
                            f'rel="next", <{self.link_base}/orgs/acme/members?role=member&per_page=100'
                            f'&page=2>; rel="last"'})
            if q.get("role") == "member":
                return httpx.Response(200, json=[_user("carol", 3)])
        if path == "/orgs/acme/outside_collaborators":
            return httpx.Response(200, json=[_user("dave", 4)])
        if path == "/orgs/acme/repos":
            return httpx.Response(200, json=[
                {"id": 10, "name": "api", "full_name": "acme/api", "private": True,
                 "visibility": "private", "archived": False, "default_branch": "main"},
                {"id": 11, "name": "web", "full_name": "acme/web", "private": False,
                 "visibility": "public", "archived": False, "default_branch": "main"},
                {"id": 12, "name": "lib", "full_name": "acme/lib", "private": True,
                 "visibility": "internal", "archived": False, "default_branch": "trunk"},
                {"id": 13, "name": "old", "full_name": "acme/old", "private": True,
                 "visibility": "private", "archived": True, "default_branch": "master"},
            ])
        if path.endswith("/protection"):
            repo = path.split("/")[3]
            status = self.protection_status.get(repo)
            if status:
                return httpx.Response(status, json={"message": "Resource not accessible"})
            if repo == "api":
                return httpx.Response(200, json={
                    "required_pull_request_reviews": {"required_approving_review_count": 2},
                    "enforce_admins": {"enabled": True},
                    "required_status_checks": {"strict": True, "contexts": ["ci"]},
                    "allow_force_pushes": {"enabled": False},
                    "allow_deletions": {"enabled": False}})
            return httpx.Response(404, json={"message": "Branch not protected"})
        if "/rules/branches/" in path:
            if path.split("/")[3] == "lib":
                return httpx.Response(200, json=[
                    {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
                    {"type": "non_fast_forward"}])
            return httpx.Response(200, json=[])
        if path == "/graphql":
            idp = {"ssoUrl": "https://idp.example/sso"} if self.saml else None
            return httpx.Response(200, json={"data": {"organization": {"samlIdentityProvider": idp}}})
        if path == "/app/installations/777/access_tokens" and request.method == "POST":
            return httpx.Response(201, json={"token": "ghs_installationTOKEN000000000000"})
        return httpx.Response(404, json={"message": "Not Found"})


def _ctx(fake, *, config=None, credentials=None, base=API):
    http = IntegrationHttp(base, transport=httpx.MockTransport(fake), sleep=lambda s: None)
    cfg = {"org": "acme", "auth_method": "pat", **(config or {})}
    return SyncContext(connector={"id": "c1", "tenant_id": "t1", "connector_type": "github",
                                  "name": "acme", "mode": "EXTERNAL", "base_url": base,
                                  "config": cfg},
                       credentials=credentials if credentials is not None else {"token": TOKEN},
                       http=http, log=logger)


def _evidence(ctx):
    return {e.key: e for e in ctx.evidence}


# ── owner token, everything visible ─────────────────────────────────────────────────────

def test_owner_token_collects_all_five_evidence_keys():
    fake = FakeGitHub()
    ctx = _ctx(fake)
    github.Connector().sync(ctx)
    ev = _evidence(ctx)
    assert set(ev) == {k.key for k in github.TYPE.evidence_keys}
    settings = ev["github.org_security_settings"].payload
    assert settings["two_factor_requirement"] == {"visible": True, "enabled": True}
    assert settings["saml_sso"] == {"determinable": True, "enabled": True,
                                    "sso_url": "https://idp.example/sso"}
    assert ev["github.org_security_settings"].summary == {"two_factor_required": True,
                                                          "saml_sso": "enabled"}
    assert ev["github.members_without_2fa"].payload["members"] == ["bob"]
    members = ev["github.org_members"].payload
    assert [m["login"] for m in members["members"]] == ["alice", "bob", "carol"]   # 2 pages
    assert members["outside_collaborators"] == {"visible": True, "count": 1, "logins": ["dave"]}
    assert ev["github.org_admins"].payload["admins"] == [{"login": "alice", "id": 1}]
    prot = ev["github.default_branch_protection"].payload
    assert (prot["repositories"], prot["protected"]) == (3, 2)        # archived repo skipped
    assert prot["unprotected"] == ["acme/web"] and prot["not_visible"] == []
    by = {r["full_name"]: r for r in prot["repos"]}
    assert by["acme/api"]["via"] == ["classic"] and by["acme/api"]["required_approving_review_count"] == 2
    assert by["acme/api"]["enforce_admins"] is True and by["acme/api"]["required_status_checks"]
    assert by["acme/lib"]["via"] == ["ruleset"] and by["acme/lib"]["allows_force_pushes"] is False
    assert by["acme/web"]["protected"] is False
    assert {o[0] for o in ctx.objects} == {"github.member", "github.repo"}
    assert {o[2] for o in ctx.objects if o[0] == "github.member"} == {"alice", "bob", "carol"}
    assert ctx.errors == []
    # suggested controls as the plan names them
    want = {"github.org_security_settings": ("AM 3.a",), "github.members_without_2fa": ("AM 3.a",),
            "github.org_members": ("AM 8.a", "AM 6.a"), "github.org_admins": ("AM 5.a",),
            "github.default_branch_protection": ("VP 5.a", "AS 1.a")}
    assert {k.key: k.suggested_control_codes for k in github.TYPE.evidence_keys} == want


def test_requests_carry_the_token_and_api_version_but_payloads_do_not():
    fake = FakeGitHub()
    ctx = _ctx(fake)
    github.Connector().sync(ctx)
    assert all(r.headers["authorization"] == f"Bearer {TOKEN}" for r in fake.requests)
    assert all(r.headers["x-github-api-version"] == "2022-11-28" for r in fake.requests)
    blob = json.dumps([e.payload for e in ctx.evidence] + [o[3] for o in ctx.objects])
    assert TOKEN not in blob and "avatars.example" not in blob


def test_payloads_are_deterministic_across_runs():
    a, b = _ctx(FakeGitHub()), _ctx(FakeGitHub())
    github.Connector().sync(a)
    github.Connector().sync(b)
    from api.integrations.engine import canonical_bytes
    assert [canonical_bytes(e.payload) for e in a.evidence] == \
        [canonical_bytes(e.payload) for e in b.evidence]


def test_two_factor_not_required_is_recorded_as_false():
    ctx = _ctx(FakeGitHub(two_factor=False, saml=False))
    github.Connector().sync(ctx)
    s = _evidence(ctx)["github.org_security_settings"]
    assert s.payload["two_factor_requirement"] == {"visible": True, "enabled": False}
    assert s.payload["saml_sso"] == {"determinable": True, "enabled": False}
    assert s.summary["saml_sso"] == "not enabled"


# ── non-owner token ─────────────────────────────────────────────────────────────────────

def test_non_owner_token_never_asks_owner_only_endpoints():
    fake = FakeGitHub(owner=False, saml=False)
    ctx = _ctx(fake)
    github.Connector().sync(ctx)
    asked = [(r.url.path, dict(r.url.params)) for r in fake.requests]
    assert not any(p == "/orgs/acme/outside_collaborators" for p, _ in asked)
    assert not any(q.get("filter") == "2fa_disabled" for _p, q in asked)
    ev = _evidence(ctx)
    no2fa = ev["github.members_without_2fa"].payload
    assert no2fa["visible"] is False and no2fa["count"] is None and no2fa["members"] == []
    assert ev["github.org_security_settings"].payload["two_factor_requirement"]["visible"] is False
    assert ev["github.org_security_settings"].summary["saml_sso"] == "not determinable"
    assert ev["github.org_members"].payload["outside_collaborators"]["visible"] is False
    member = next(o for o in ctx.objects if o[0] == "github.member")
    assert member[3]["two_factor_disabled"] is None


def test_test_reports_owner_and_member_access():
    r = github.Connector().test(_ctx(FakeGitHub()))
    assert r.ok and "owner-level" in r.message and r.details["owner_view"] is True
    r = github.Connector().test(_ctx(FakeGitHub(owner=False)))
    assert r.ok and "member-level" in r.message


# ── branch protection visibility ────────────────────────────────────────────────────────

def test_unreadable_branch_protection_is_a_partial_not_a_guess():
    fake = FakeGitHub()
    fake.protection_status["web"] = 403
    ctx = _ctx(fake)
    github.Connector().sync(ctx)
    prot = _evidence(ctx)["github.default_branch_protection"].payload
    assert prot["not_visible"] == ["acme/web"] and prot["unprotected"] == []
    assert _evidence(ctx)["github.default_branch_protection"].summary["unprotected"] == 0
    assert [(e.kind, e.http_status) for e in ctx.errors] == [("AUTH", 403)]
    assert "Administration (read)" in ctx.errors[0].message


# ── errors ──────────────────────────────────────────────────────────────────────────────

def test_401_is_auth():
    fake = FakeGitHub()
    fake.fail["/orgs/acme"] = httpx.Response(401, json={"message": "Bad credentials"})
    with pytest.raises(ConnectorError) as e:
        github.Connector().sync(_ctx(fake))
    assert (e.value.kind, e.value.http_status, e.value.endpoint) == ("AUTH", 401, "/orgs/acme")


def test_unknown_org_is_config():
    fake = FakeGitHub()
    fake.fail["/orgs/acme"] = httpx.Response(404, json={"message": "Not Found"})
    with pytest.raises(ConnectorError) as e:
        github.Connector().test(_ctx(fake))
    assert e.value.kind == "CONFIG" and "acme" in e.value.message


def test_403_with_exhausted_rate_limit_is_rate_limit_even_where_403_is_tolerated():
    fake = FakeGitHub()
    limited = httpx.Response(403, json={"message": "API rate limit exceeded"},
                             headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "4102444800"})
    fake.fail["/repos/acme/api/branches/main/protection"] = limited
    with pytest.raises(ConnectorError) as e:
        github.Connector().sync(_ctx(fake))
    assert e.value.kind == "RATE_LIMIT" and e.value.http_status == 403
    assert "2100-01-01" in e.value.message


def test_429_with_retry_after_is_retried_then_succeeds():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "1"})
        return httpx.Response(200, json={"ok": True})

    waits = []
    http = IntegrationHttp(API, transport=httpx.MockTransport(handler), sleep=waits.append)
    assert http.get_json("/rate_limit") == {"ok": True}
    assert calls["n"] == 2 and waits == [1.0]


def test_429_that_never_clears_is_rate_limit():
    http = IntegrationHttp(API, transport=httpx.MockTransport(
        lambda r: httpx.Response(429, headers={"retry-after": "0"})), sleep=lambda s: None)
    with pytest.raises(ConnectorError) as e:
        http.get("/orgs/acme")
    assert e.value.kind == "RATE_LIMIT"


def test_a_long_retry_after_is_not_slept_on():
    waits = []
    http = IntegrationHttp(API, transport=httpx.MockTransport(
        lambda r: httpx.Response(429, headers={"retry-after": "3600"})), sleep=waits.append)
    with pytest.raises(ConnectorError) as e:
        http.get("/orgs/acme")
    assert e.value.kind == "RATE_LIMIT" and waits == []


def test_network_and_timeout_errors_are_classified_and_retried():
    def boom(request):
        raise httpx.ConnectError("connection refused", request=request)

    waits = []
    http = IntegrationHttp(API, transport=httpx.MockTransport(boom), sleep=waits.append, retries=2)
    with pytest.raises(ConnectorError) as e:
        http.get("/orgs/acme")
    assert e.value.kind == "NETWORK" and len(waits) == 2

    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    http = IntegrationHttp(API, transport=httpx.MockTransport(slow), sleep=lambda s: None)
    with pytest.raises(ConnectorError) as e:
        http.get("/orgs/acme?secret=1")
    assert e.value.kind == "TIMEOUT" and e.value.endpoint == "/orgs/acme"   # path only


def test_tls_failure_is_tls():
    def bad_cert(request):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed",
                                 request=request)

    http = IntegrationHttp(API, transport=httpx.MockTransport(bad_cert), sleep=lambda s: None)
    with pytest.raises(ConnectorError) as e:
        http.get("/orgs/acme")
    assert e.value.kind == "TLS"


def test_non_json_is_parse():
    http = IntegrationHttp(API, transport=httpx.MockTransport(
        lambda r: httpx.Response(200, text="<html>")), sleep=lambda s: None)
    with pytest.raises(ConnectorError) as e:
        http.get_json("/orgs/acme")
    assert e.value.kind == "PARSE"


def test_pagination_refuses_to_follow_another_host():
    def handler(request):
        return httpx.Response(200, json=[1], headers={
            "link": '<http://169.254.169.254/latest>; rel="next"'})

    http = IntegrationHttp(API, transport=httpx.MockTransport(handler), sleep=lambda s: None)
    with pytest.raises(ConnectorError) as e:
        list(http.paginate("/orgs/acme/repos"))
    assert e.value.kind in ("PARSE", "CONFIG")


def test_parse_link_header():
    links = parse_link_header('<https://x/a?page=2>; rel="next", <https://x/a?page=9>; rel="last"')
    assert links == {"next": "https://x/a?page=2", "last": "https://x/a?page=9"}
    assert parse_link_header(None) == {}


# ── GitHub App and GHES ─────────────────────────────────────────────────────────────────

def _pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def test_github_app_mints_an_installation_token():
    import jwt
    fake = FakeGitHub()
    pem = _pem()
    ctx = _ctx(fake, config={"auth_method": "app", "app_id": "42", "installation_id": "777"},
               credentials={"app_private_key": pem})
    github.Connector().sync(ctx)
    mint = fake.requests[0]
    assert mint.method == "POST" and mint.url.path == "/app/installations/777/access_tokens"
    claims = jwt.decode(mint.headers["authorization"].split()[1], options={"verify_signature": False})
    assert claims["iss"] == "42" and claims["exp"] - claims["iat"] <= 600
    assert all(r.headers["authorization"] == "Bearer ghs_installationTOKEN000000000000"
               for r in fake.requests[1:])


def test_github_app_with_a_bad_key_is_config_and_does_not_echo_it():
    ctx = _ctx(FakeGitHub(), config={"auth_method": "app", "app_id": "42", "installation_id": "777"},
               credentials={"app_private_key": "-----BEGIN RSA PRIVATE KEY-----\nnotakey\n"})
    with pytest.raises(ConnectorError) as e:
        github.Connector().sync(ctx)
    assert e.value.kind == "CONFIG" and "notakey" not in e.value.message


def test_validate_requires_the_right_credentials():
    v = github.Connector().validate
    assert v(config={"org": "acme", "auth_method": "pat"}, credentials={}, creating=True)
    assert v(config={"org": "acme", "auth_method": "pat"}, credentials={"token": "x"},
             creating=True) == []
    errs = v(config={"org": "acme", "auth_method": "app", "app_id": "x"}, credentials={},
             creating=True)
    assert len(errs) == 3
    assert v(config={"auth_method": "pat"}, credentials={"token": "x"}, creating=True)


def test_ghes_graphql_url():
    assert github._graphql_url("https://ghe.example.com/api/v3") == "https://ghe.example.com/api/graphql"
    assert github._graphql_url("https://api.github.com") == "https://api.github.com/graphql"


def test_ghes_base_url_is_used_for_every_call():
    fake = FakeGitHub()
    ghes = "https://ghe.example.com/api/v3"
    fake.link_base = ghes

    def handler(request):
        assert request.url.host == "ghe.example.com"
        request.url = request.url.copy_with(path=request.url.path.replace("/api/v3", "")
                                            .replace("/api/graphql", "/graphql"))
        return fake(request)

    http = IntegrationHttp(ghes, transport=httpx.MockTransport(handler), sleep=lambda s: None)
    ctx = SyncContext(connector={"id": "c", "tenant_id": "t", "connector_type": "github",
                                 "name": "ghes", "mode": "EXTERNAL", "base_url": ghes,
                                 "config": {"org": "acme", "auth_method": "pat"}},
                      credentials={"token": TOKEN}, http=http, log=logger)
    github.Connector().sync(ctx)
    assert len(ctx.evidence) == 5


# ── through the API and the engine ──────────────────────────────────────────────────────

def test_end_to_end_sync_through_the_api(app_client, monkeypatch):
    from api.integrations import engine
    from tests.test_36_framework import _q, org
    fake = FakeGitHub()
    monkeypatch.setattr(engine, "TRANSPORT", httpx.MockTransport(fake))
    tid, h = org(app_client)
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "github", "name": "acme", "config": {"org": "acme"},
        "credentials": {"token": TOKEN}})
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["base_url"] == API and c["credentials_hint"] == "•••• 7890"
    assert c["config"] == {"org": "acme", "auth_method": "pat", "include_archived": False}
    t = app_client.post(f"/api/connectors/{c['id']}/test", headers=h).json()
    assert t["ok"] is True and "owner-level" in t["message"]
    s = app_client.post(f"/api/connectors/{c['id']}/sync", headers=h)
    assert s.status_code == 202
    sync = app_client.get(f"/api/connectors/{c['id']}/syncs/{s.json()['sync_id']}", headers=h).json()
    assert sync["status"] == "SUCCEEDED" and sync["evidence_created"] == 5, sync
    ev = app_client.get(f"/api/connectors/{c['id']}/evidence", headers=h).json()
    assert len(ev) == 5 and all(e["status"] == "valid" for e in ev)
    prot = next(e for e in ev if e["evidence_key"] == "github.default_branch_protection")
    assert {x["code"] for x in prot["suggested_controls"]} == {"VP 5.a", "AS 1.a"}
    assert all(x["control_id"] for x in prot["suggested_controls"])          # seeded library
    objs = app_client.get(f"/api/connectors/{c['id']}/objects?type=github.repo", headers=h).json()
    assert objs["counts"] == {"github.member": 3, "github.repo": 3}
    # a second, unchanged sync writes no new snapshots
    app_client.post(f"/api/connectors/{c['id']}/sync", headers=h)
    assert len(_q("SELECT id FROM connector_evidence_snapshots WHERE connector_id=:c",
                  c=c["id"])) == 5
    # replacing the token: omitted keeps it, a new one replaces it
    r = app_client.patch(f"/api/connectors/{c['id']}", headers=h,
                         json={"credentials": {"token": ""}, "name": "acme-org"})
    assert r.status_code == 200 and r.json()["credentials_hint"] == "•••• 7890"
    r = app_client.patch(f"/api/connectors/{c['id']}", headers=h,
                         json={"credentials": {"token": "github_pat_REPLACEMENT_abcd"}})
    assert r.json()["credentials_hint"] == "•••• abcd"


def test_end_to_end_bad_token_fails_with_auth(app_client, monkeypatch):
    from api.integrations import engine
    from tests.test_36_framework import org
    fake = FakeGitHub()
    fake.fail["/orgs/acme"] = httpx.Response(401, json={"message": "Bad credentials"})
    monkeypatch.setattr(engine, "TRANSPORT", httpx.MockTransport(fake))
    _tid, h = org(app_client)
    c = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "github", "name": "acme", "config": {"org": "acme"},
        "credentials": {"token": TOKEN}}).json()
    s = app_client.post(f"/api/connectors/{c['id']}/sync", headers=h).json()
    sync = app_client.get(f"/api/connectors/{c['id']}/syncs/{s['sync_id']}", headers=h).json()
    assert sync["status"] == "FAILED" and sync["errors"][0]["kind"] == "AUTH"
    assert sync["errors"][0]["http_status"] == 401 and TOKEN not in json.dumps(sync)


def test_create_github_requires_org_and_token(app_client):
    from tests.test_36_framework import org
    _tid, h = org(app_client)
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "github", "name": "x", "config": {"org": "acme"}})
    assert r.status_code == 400 and "token" in r.json()["detail"]
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "github", "name": "x", "credentials": {"token": TOKEN}})
    assert r.status_code == 400 and "Organisation" in r.json()["detail"]
