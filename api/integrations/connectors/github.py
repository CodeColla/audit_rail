"""GitHub evidence connector (#36, phase 1). Setup for admins: github.md next to this file.

Read-only. Authenticates with a fine-grained personal access token or a GitHub App
installation (App ID + private key + installation ID → a one-hour installation token). Works
against github.com and GitHub Enterprise Server (`base_url` = `https://<host>/api/v3`).

Owner-only facts (the 2FA requirement, members without 2FA, outside collaborators) are only
asked for when the token can see them: GitHub silently ignores `filter=2fa_disabled` for a
non-owner and would return every member, which would be recorded as "nobody has 2FA". The
evidence says "not visible to this token" instead.

Every evidence payload is deterministic (sorted, no timestamps), so an unchanged organisation
re-syncs without producing a new snapshot.
"""

from __future__ import annotations

import time
from urllib.parse import quote, urlsplit, urlunsplit

from api.integrations.base import BaseConnector, ConnectorError, SyncContext, TestResult
from api.integrations.registry import ConnectorType, EvidenceKey, Field

GITHUB_API = "https://api.github.com"
_API_VERSION = "2022-11-28"
_AUTH = ("auth_method", ("app",))
_PAT = ("auth_method", ("pat",))

#: Organisation settings that matter to an auditor, as GET /orgs/{org} names them.
_SETTINGS = (
    "default_repository_permission", "members_can_create_repositories",
    "members_can_create_public_repositories", "members_can_create_private_repositories",
    "members_can_fork_private_repositories", "web_commit_signoff_required",
    "advanced_security_enabled_for_new_repositories",
    "dependabot_alerts_enabled_for_new_repositories",
    "dependabot_security_updates_enabled_for_new_repositories",
    "dependency_graph_enabled_for_new_repositories",
    "secret_scanning_enabled_for_new_repositories",
    "secret_scanning_push_protection_enabled_for_new_repositories",
)
#: Ruleset rule types that make a default branch "protected" in the sense auditors mean.
_PROTECTING_RULES = {"pull_request", "non_fast_forward", "deletion", "update",
                     "required_status_checks"}

TYPE = ConnectorType(
    key="github",
    display_name="GitHub",
    category="SAAS_IDP",
    description="Organisation security settings, 2FA and SSO, members and admins, and "
                "default-branch protection from GitHub.com or GitHub Enterprise Server.",
    modes=("EXTERNAL",),
    default_base_url=GITHUB_API,
    credential_fields=(
        Field("token", "Fine-grained personal access token", type="password", secret=True,
              show_when=_PAT, placeholder="github_pat_…",
              help="Organisation permissions: Members (read) and Administration (read). "
                   "Repository permissions: Administration (read) and Metadata (read)."),
        Field("app_private_key", "GitHub App private key (PEM)", type="textarea", secret=True,
              show_when=_AUTH, placeholder="-----BEGIN RSA PRIVATE KEY-----"),
    ),
    config_fields=(
        Field("org", "Organisation", required=True, placeholder="acme",
              help="The organisation's login, as in github.com/acme."),
        Field("auth_method", "Authentication", type="select", required=True, default="pat",
              options=(("pat", "Personal access token"), ("app", "GitHub App"))),
        Field("app_id", "App ID", show_when=_AUTH, placeholder="123456"),
        Field("installation_id", "Installation ID", show_when=_AUTH, placeholder="12345678"),
        Field("include_archived", "Include archived repositories", type="checkbox",
              default=False),
    ),
    evidence_keys=(
        EvidenceKey("github.org_security_settings", "GitHub organisation security settings",
                    "2FA requirement, SAML SSO and the organisation's repository defaults.",
                    suggested_control_codes=("AM 3.a",), freshness_days=90),
        EvidenceKey("github.members_without_2fa", "GitHub members without 2FA",
                    "Members who have not enabled two-factor authentication.",
                    suggested_control_codes=("AM 3.a",), freshness_days=90),
        EvidenceKey("github.org_members", "GitHub organisation members",
                    "Every member with their role, and outside collaborators.",
                    suggested_control_codes=("AM 8.a", "AM 6.a"), freshness_days=90),
        EvidenceKey("github.org_admins", "GitHub organisation owners",
                    "Members holding the owner (admin) role.",
                    suggested_control_codes=("AM 5.a",), freshness_days=90),
        EvidenceKey("github.default_branch_protection", "GitHub default-branch protection",
                    "Branch protection and rulesets on every repository's default branch.",
                    suggested_control_codes=("VP 5.a", "AS 1.a"), freshness_days=90),
    ),
    object_types=("github.member", "github.repo"),
    min_interval_minutes=60,
    default_interval_minutes=1440,
    setup_steps=(
        "Create a fine-grained personal access token owned by an organisation owner "
        "(Settings → Developer settings → Fine-grained tokens), with the organisation as the "
        "resource owner.",
        "Grant read-only access: Organisation › Members and Administration; Repository › "
        "Administration and Metadata, on all repositories.",
        "Or install a GitHub App with the same read permissions and use its App ID, private "
        "key and installation ID.",
        "Enter the organisation's login, paste the token, then Save & test.",
        "For GitHub Enterprise Server set the base URL to https://<your-host>/api/v3. The "
        "AuditRail server needs outbound HTTPS to GitHub (or to your GHES host).",
    ),
    docs_path="api/integrations/connectors/github.md",
)


def _graphql_url(base_url: str) -> str:
    parts = urlsplit(base_url.rstrip("/"))
    if parts.path.endswith("/api/v3"):
        return urlunsplit(parts._replace(path=parts.path[: -len("/v3")] + "/graphql"))
    return base_url.rstrip("/") + "/graphql"


class Connector(BaseConnector):
    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        errs = []
        method = config.get("auth_method") or "pat"
        if method not in ("pat", "app"):
            errs.append("auth_method must be pat or app")
        elif method == "pat" and not credentials.get("token"):
            errs.append("a personal access token is required")
        elif method == "app":
            if not str(config.get("app_id") or "").strip().isdigit():
                errs.append("the GitHub App ID must be a number")
            if not str(config.get("installation_id") or "").strip().isdigit():
                errs.append("the installation ID must be a number")
            if not credentials.get("app_private_key"):
                errs.append("the GitHub App private key is required")
        if not str(config.get("org") or "").strip():
            errs.append("the organisation is required")
        return errs

    # ── auth ────────────────────────────────────────────────────────────────────────────

    def _installation_token(self, ctx: SyncContext) -> str:
        import jwt
        app_id = str(ctx.config.get("app_id") or "").strip()
        inst = str(ctx.config.get("installation_id") or "").strip()
        now = int(time.time())
        try:
            assertion = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": app_id},
                                   ctx.credentials.get("app_private_key", ""), algorithm="RS256")
        except Exception:  # noqa: BLE001 — never echo the key or the parser's view of it
            raise ConnectorError("CONFIG", "the GitHub App private key is not a valid PEM key") from None
        resp = ctx.http.request("POST", f"/app/installations/{quote(inst)}/access_tokens",
                                headers={"Authorization": f"Bearer {assertion}"})
        token = (resp.json() or {}).get("token")
        if not token:
            raise ConnectorError("AUTH", "GitHub did not issue an installation token",
                                 endpoint="/app/installations/{id}/access_tokens")
        return token

    def _authenticate(self, ctx: SyncContext) -> None:
        h = ctx.http.headers
        h["Accept"] = "application/vnd.github+json"
        h["X-GitHub-Api-Version"] = _API_VERSION
        h["User-Agent"] = "AuditRail-Integrations"
        if (ctx.config.get("auth_method") or "pat") == "app":
            token = self._installation_token(ctx)
        else:
            token = (ctx.credentials.get("token") or "").strip()
            if not token:
                raise ConnectorError("CONFIG", "no personal access token is stored")
        h["Authorization"] = f"Bearer {token}"

    def _org(self, ctx: SyncContext) -> dict:
        org = str(ctx.config.get("org") or "").strip()
        resp = ctx.http.get(f"/orgs/{quote(org)}", ok=(404,))
        if resp.status_code == 404:
            raise ConnectorError("CONFIG", f"organisation {org!r} was not found, or this token "
                                           "cannot see it", http_status=404, endpoint="/orgs/{org}")
        data = resp.json()
        if not isinstance(data, dict) or "login" not in data:
            raise ConnectorError("PARSE", "unexpected response from /orgs/{org}",
                                 endpoint="/orgs/{org}")
        return data

    # ── test ────────────────────────────────────────────────────────────────────────────

    def test(self, ctx: SyncContext) -> TestResult:
        self._authenticate(ctx)
        org = self._org(ctx)
        owner = org.get("two_factor_requirement_enabled") is not None
        access = "owner-level access" if owner else \
            "member-level access (2FA and outside collaborators will not be visible)"
        return TestResult(True, f"Connected to {org['login']} with {access}",
                          {"organization": org["login"], "owner_view": owner})

    # ── sync ────────────────────────────────────────────────────────────────────────────

    def _saml(self, ctx: SyncContext, login: str, owner: bool) -> dict:
        query = ("query($login: String!) { organization(login: $login) "
                 "{ samlIdentityProvider { ssoUrl } } }")
        try:
            resp = ctx.http.request("POST", _graphql_url(ctx.http.base_url),
                                    json={"query": query, "variables": {"login": login}})
            body = resp.json()
        except ConnectorError as e:
            if e.kind == "RATE_LIMIT":
                raise
            return {"determinable": False, "enabled": None,
                    "reason": "the GraphQL API was not available to this token"}
        except ValueError:
            return {"determinable": False, "enabled": None, "reason": "unexpected GraphQL response"}
        if not isinstance(body, dict) or body.get("errors") or not body.get("data"):
            return {"determinable": False, "enabled": None,
                    "reason": "SAML SSO is reported only for GitHub Enterprise Cloud organisations"}
        idp = ((body["data"] or {}).get("organization") or {}).get("samlIdentityProvider")
        if idp:
            return {"determinable": True, "enabled": True, "sso_url": idp.get("ssoUrl")}
        if owner:
            return {"determinable": True, "enabled": False}
        return {"determinable": False, "enabled": None,
                "reason": "only an organisation owner's token can see SAML SSO configuration"}

    def _list(self, ctx: SyncContext, path: str, **params) -> list:
        return list(ctx.http.paginate(path, params={"per_page": 100, **params}))

    def _branch_state(self, ctx: SyncContext, full_name: str, branch: str) -> dict:
        repo_path = "/".join(quote(p, safe="") for p in full_name.split("/", 1))
        b = quote(branch, safe="")
        prot = ctx.http.get(f"/repos/{repo_path}/branches/{b}/protection", ok=(403, 404))
        rules_resp = ctx.http.get(f"/repos/{repo_path}/rules/branches/{b}", ok=(403, 404))
        classic = prot.json() if prot.status_code == 200 else None
        rules = rules_resp.json() if rules_resp.status_code == 200 else []
        if not isinstance(rules, list):
            rules = []
        rule_types = sorted({r.get("type") for r in rules if isinstance(r, dict) and r.get("type")})
        reviews = None
        if classic and classic.get("required_pull_request_reviews"):
            reviews = classic["required_pull_request_reviews"].get("required_approving_review_count", 0)
        for r in rules:
            if isinstance(r, dict) and r.get("type") == "pull_request":
                n = (r.get("parameters") or {}).get("required_approving_review_count")
                if isinstance(n, int):
                    reviews = max(reviews or 0, n)
        via = (["classic"] if classic else []) + \
              (["ruleset"] if _PROTECTING_RULES.intersection(rule_types) else [])

        def _enabled(key):
            v = (classic or {}).get(key)
            return v.get("enabled") if isinstance(v, dict) else None

        force_push = _enabled("allow_force_pushes")
        if "non_fast_forward" in rule_types:
            force_push = False
        deletions = _enabled("allow_deletions")
        if "deletion" in rule_types:
            deletions = False
        return {
            "protected": bool(via), "via": via,
            "protection_visible": prot.status_code != 403,
            "required_approving_review_count": reviews,
            "enforce_admins": _enabled("enforce_admins"),
            "required_status_checks": bool((classic or {}).get("required_status_checks"))
                                      or "required_status_checks" in rule_types,
            "allows_force_pushes": force_push, "allows_deletions": deletions,
            "ruleset_rules": rule_types,
        }

    def sync(self, ctx: SyncContext) -> None:
        self._authenticate(ctx)
        org = self._org(ctx)
        login = org["login"]
        owner = org.get("two_factor_requirement_enabled") is not None
        o = quote(login)
        org_ref = f"/orgs/{login}"

        # members and roles
        members: dict[str, dict] = {}
        for role in ("admin", "member"):
            for m in self._list(ctx, f"/orgs/{o}/members", role=role):
                if isinstance(m, dict) and m.get("login"):
                    members[m["login"]] = {"login": m["login"], "id": m.get("id"), "role": role,
                                           "type": m.get("type"),
                                           "site_admin": bool(m.get("site_admin"))}
        no_2fa: list[str] | None = None
        outside: list[str] | None = None
        if owner:
            try:
                no_2fa = sorted(m["login"] for m in self._list(ctx, f"/orgs/{o}/members",
                                                                filter="2fa_disabled")
                                if isinstance(m, dict) and m.get("login"))
            except ConnectorError as e:
                if e.kind == "RATE_LIMIT":
                    raise
                ctx.error(e.kind, f"could not list members without 2FA: {e.message}",
                          http_status=e.http_status, endpoint=e.endpoint)
            try:
                outside = sorted(m["login"] for m in self._list(ctx, f"/orgs/{o}/outside_collaborators")
                                 if isinstance(m, dict) and m.get("login"))
            except ConnectorError as e:
                if e.kind == "RATE_LIMIT":
                    raise
                ctx.error(e.kind, f"could not list outside collaborators: {e.message}",
                          http_status=e.http_status, endpoint=e.endpoint)

        no_2fa_set = set(no_2fa or [])
        for m in sorted(members.values(), key=lambda x: x["login"].lower()):
            ctx.emit_object("github.member", m["id"] if m["id"] is not None else m["login"],
                            {**m, "two_factor_disabled": (m["login"] in no_2fa_set)
                             if no_2fa is not None else None}, display_name=m["login"])

        # repositories and their default branches
        include_archived = bool(ctx.config.get("include_archived"))
        repos = []
        not_visible = 0
        for r in self._list(ctx, f"/orgs/{o}/repos", type="all"):
            if not isinstance(r, dict) or not r.get("full_name"):
                continue
            if r.get("archived") and not include_archived:
                continue
            branch = r.get("default_branch")
            state = self._branch_state(ctx, r["full_name"], branch) if branch else {
                "protected": False, "via": [], "protection_visible": True,
                "required_approving_review_count": None, "enforce_admins": None,
                "required_status_checks": False, "allows_force_pushes": None,
                "allows_deletions": None, "ruleset_rules": []}
            if not state["protection_visible"]:
                not_visible += 1
            entry = {"name": r.get("name"), "full_name": r["full_name"],
                     "private": bool(r.get("private")), "visibility": r.get("visibility"),
                     "archived": bool(r.get("archived")), "default_branch": branch, **state}
            repos.append(entry)
            ctx.emit_object("github.repo", r.get("id") or r["full_name"], entry,
                            display_name=r["full_name"])
        repos.sort(key=lambda x: x["full_name"].lower())
        if not_visible:
            ctx.error("AUTH", f"branch protection is not readable on {not_visible} "
                              "repositories — grant the token Repository › Administration (read)",
                      http_status=403, endpoint="/repos/{owner}/{repo}/branches/{branch}/protection")

        saml = self._saml(ctx, login, owner)
        member_list = sorted(members.values(), key=lambda x: x["login"].lower())
        admins = [{"login": m["login"], "id": m["id"]} for m in member_list if m["role"] == "admin"]

        ctx.emit_evidence("github.org_security_settings", {
            "organization": login,
            "token_is_owner": owner,
            "two_factor_requirement": {"visible": owner,
                                       "enabled": org.get("two_factor_requirement_enabled")},
            "saml_sso": saml,
            "plan": (org.get("plan") or {}).get("name"),
            "settings": {k: org.get(k) for k in _SETTINGS},
        }, summary={
            "two_factor_required": org.get("two_factor_requirement_enabled"),
            "saml_sso": "enabled" if saml.get("enabled") else
                        ("not enabled" if saml.get("determinable") else "not determinable"),
        }, source_ref=org_ref)
        ctx.emit_evidence("github.members_without_2fa", {
            "organization": login, "visible": no_2fa is not None,
            "count": len(no_2fa) if no_2fa is not None else None, "members": no_2fa or [],
            **({} if no_2fa is not None else
               {"reason": "only an organisation owner's token can list members without 2FA"}),
        }, summary={"visible": no_2fa is not None,
                    "count": len(no_2fa) if no_2fa is not None else None},
            source_ref=f"{org_ref}/members?filter=2fa_disabled")
        ctx.emit_evidence("github.org_members", {
            "organization": login, "count": len(member_list),
            "members": [{"login": m["login"], "id": m["id"], "role": m["role"]} for m in member_list],
            "outside_collaborators": {"visible": outside is not None,
                                      "count": len(outside) if outside is not None else None,
                                      "logins": outside or []},
        }, summary={"count": len(member_list), "admins": len(admins),
                    "outside_collaborators": len(outside) if outside is not None else None},
            source_ref=f"{org_ref}/members")
        ctx.emit_evidence("github.org_admins", {
            "organization": login, "count": len(admins), "admins": admins,
        }, summary={"count": len(admins)}, source_ref=f"{org_ref}/members?role=admin")
        protected = [r for r in repos if r["protected"]]
        unprotected = [r["full_name"] for r in repos
                       if not r["protected"] and r["protection_visible"]]
        ctx.emit_evidence("github.default_branch_protection", {
            "organization": login, "repositories": len(repos), "protected": len(protected),
            "unprotected": unprotected,
            "not_visible": [r["full_name"] for r in repos if not r["protection_visible"]],
            "repos": repos,
        }, summary={"repositories": len(repos), "protected": len(protected),
                    "unprotected": len(unprotected),
                    "not_visible": not_visible},
            source_ref=f"{org_ref}/repos")
