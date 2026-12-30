"""RBAC — module × action permissions (P4-S2).

The vocabulary lives here rather than in a CHECK constraint, so adding a module is a code
change, not a migration. A role is a bundle of (module, action) pairs; a membership points
at one role.

Resolution order for a caller, cheapest first:

  1. **Super Admin** of the organisation (`tenants.super_admin_user_id`) → everything.
     They own the org; locking them out of their own tenant is never useful.
  2. **`tenant_members.role_id`** → that role's rows in `role_permissions`.
  3. **Legacy fallback** — a membership with no `role_id` (pre-P4 rows, and fixtures that
     insert memberships directly) resolves through LEGACY_ROLE_MAP so nothing that worked
     before P4-S2 breaks. New members always get an explicit role.

Permissions are read from the DB **per request**, never trusted from the JWT: `get_caller`
takes `role`/`tid` straight from the token and never re-checks membership, so a revoked or
demoted member would otherwise keep their access until the 12h token expired.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from sqlalchemy import select

from api.core.auth import Principal, get_member_or_machine
from api.core.database import engine, t

# ── vocabulary ──────────────────────────────────────────────────────────────────────────
VIEW, ADD, EDIT, DELETE = "view", "add", "edit", "delete"
APPROVE, PUBLISH = "approve", "publish"
CRUD = (VIEW, ADD, EDIT, DELETE)

#: module -> the actions that mean something for it. This drives the role checkbox matrix.
MODULES: dict[str, tuple[str, ...]] = {
    "dashboard":     (VIEW,),
    "people":        CRUD,
    # #32: periodic access reviews. ADD creates a campaign; EDIT runs it (import, start, decide
    # any entry, mark revokes actioned, complete); DELETE removes a draft campaign.
    "access_reviews": CRUD,
    "users":         CRUD,                      # logins, memberships, invites
    "roles":         CRUD,                      # the RBAC screen itself
    "org":           (VIEW, EDIT, ADD),         # organisation settings; ADD = create another
    "audits":        CRUD,
    # #28: approved questionnaire answers. EDIT covers create, edit, approve and retire (anyone
    # who may edit may approve, their own entries included); entries are retired, not deleted.
    "answer_library": (VIEW, EDIT),
    "controls":      CRUD,
    # #29: the Statement of Applicability of each framework. Separate from `controls` because
    # declaring a clause in or out of scope is an ISMS sign-off, often held by fewer people
    # than those who edit controls. EDIT covers applicability, justification, implementation
    # status and storing an export snapshot.
    "soa":           (VIEW, EDIT),
    "evidence":      CRUD,
    "documents":     CRUD + (APPROVE, PUBLISH),
    # #66: APPROVE = decide a submitted risk (approve, accept, return) and edit the risk
    # methodology. Submitting for approval is EDIT.
    "risks":         CRUD + (APPROVE,),
    "assets":        CRUD,
    "data":          CRUD,
    # #68: TLS certificates, software licences and subscriptions. EDIT also covers renewing,
    # linking assets/data items and the attachment.
    "certificates":  CRUD,
    "third_parties": CRUD,
    "incidents":     CRUD,
    "obligations":   CRUD,                      # hidden in the UI, still permissioned
    "tasks":         CRUD,
    # #31: catalogue + assignments. Completing one's OWN assignment (or a direct report's)
    # needs no module permission at all; see _can_complete in api/routers/training.py.
    "training":      CRUD,
    "reports":       (VIEW,),
    # #33: the public trust page. EDIT = settings and publishing (an admin act: it puts things
    # on the internet); APPROVE = working the access-request queue (grant, reject, revoke).
    "trust_center":  (VIEW, EDIT, APPROVE),
    # [1.4.0 #36] Integrations. Connecting a tool stores its credentials, so ADD/EDIT/DELETE
    # are admin acts (see EDITOR_EXCLUDED); everyone with VIEW sees status and sync history.
    "connectors":    CRUD,
    # [1.4.0 #56] Server inventory (every host-emitting connector) and auditrail-agent
    # enrolment packages. ADD = build a package / issue an install link. Pairing the bundled
    # Fleet itself is a `connectors` act.
    "servers":       CRUD,
    # [1.4.0 #69] Vulnerability management. ADD = import a scanner report; EDIT = triage
    # (owner, status, retest evidence, links to controls/findings/risks/tasks); APPROVE = accept
    # a risk, mark a false positive, manage the scan allow-list, start or schedule a bundled
    # scan, and set the SLA policy. Active scanning needs written authorisation, so APPROVE is
    # an admin act (EDITOR_EXCLUDED).
    "vulnerabilities": CRUD + (APPROVE,),
    # [1.4.0 #37] Automated control tests. The catalogue is code; ADD and DELETE are for custom
    # Fleet / osquery checks (#92): ADD = author a check or change its query (it runs on every
    # enrolled host), DELETE = delete one. EDIT = settings, control links, enable/disable, name
    # and text, "Run now" and a Fleet push; APPROVE = grant or revoke an exception, which
    # silences a failing control's alerts and findings. ADD, DELETE and APPROVE are admin acts
    # (EDITOR_EXCLUDED); an auditor gets ADD through a custom role.
    "control_tests": (VIEW, ADD, EDIT, DELETE, APPROVE),            # [1.6.0 #92 actions]
    # [1.5.0 #34]
    # Privacy registers (RoPA, DPIA, rights requests). Its own module, not `data`: rights requests
    # hold requester PII that inventory holders should not get by default. APPROVE = sign off
    # (approve / reject) a DPIA and set the rights-request deadline policy: an admin act.
    "privacy":       CRUD + (APPROVE,),
    # [1.6.0 #85]
    # The standing employee access register (applications and who has access to each). Mirrors
    # access_reviews. Building a campaign from it is an access_reviews act on top (add + edit).
    "access_register": CRUD,
}

#: Human labels for the role editor.
MODULE_LABELS = {
    "dashboard": "Dashboard", "people": "People", "access_reviews": "Access reviews", "users": "Users & logins",
    "roles": "Roles & permissions", "org": "Organisation", "audits": "Audits",
    "answer_library": "Answer library",
    "controls": "Controls", "soa": "Statement of Applicability", "evidence": "Evidence", "documents": "Documents",
    "risks": "Risks", "assets": "Assets", "data": "Data inventory",
    "certificates": "Certificates & licences",
    "third_parties": "Third parties", "incidents": "Incidents",
    "obligations": "Obligations", "tasks": "Tasks", "training": "Training",
    "reports": "Reports", "trust_center": "Trust page",
    "connectors": "Integrations",                                   # [1.4.0 #36]
    "servers": "Server inventory & agents",                         # [1.4.0 #56]
    "vulnerabilities": "Vulnerabilities",                           # [1.4.0 #69]
    "control_tests": "Control tests",                               # [1.4.0 #37]
    # [1.5.0 #34]
    "privacy": "Data privacy (RoPA, DPIA, rights requests)",
    # [1.6.0 #85]
    "access_register": "Access register",
}


#: Administering the workspace itself. Only Admin (and the Super Admin) gets these.
ADMIN_MODULES = ("users", "roles", "org")

#: Single permissions an Editor does not get even though the module is not an admin module.
#: Changing or publishing the trust page is an admin act; an Editor still works its queue.
#: Approving a risk is a sign-off (#66): an Editor submits, an Admin decides.
EDITOR_EXCLUDED = {
    ("trust_center", EDIT),
    ("risks", APPROVE),                                             # [#66]
    ("connectors", ADD), ("connectors", EDIT),                      # [1.4.0 #36]
    ("vulnerabilities", APPROVE),                                   # [1.4.0 #69]
    ("control_tests", APPROVE),                                     # [1.4.0 #37]
    # [1.5.0 #34]
    ("privacy", APPROVE),
    # [1.6.0 #92]
    ("control_tests", ADD), ("control_tests", DELETE),
}


def all_permissions() -> set[tuple[str, str]]:
    return {(m, a) for m, actions in MODULES.items() for a in actions}


def _perms(modules: dict[str, tuple[str, ...]]) -> set[tuple[str, str]]:
    return {(m, a) for m, acts in modules.items() for a in acts}


# ── system roles, seeded into every organisation ────────────────────────────────────────
SYSTEM_ROLES: dict[str, dict] = {
    "Admin": {
        "description": "Full access — the compliance department head.",
        "permissions": all_permissions,
    },
    "Editor": {
        "description": "Can create and edit compliance records, but not delete them or "
                       "manage users.",
        "permissions": lambda: _perms({
            m: tuple(a for a in acts if a != DELETE)
            for m, acts in MODULES.items() if m not in ADMIN_MODULES
        }) - EDITOR_EXCLUDED,
    },
    "Viewer": {
        "description": "Read-only across the workspace.",
        "permissions": lambda: {(m, VIEW) for m, acts in MODULES.items()
                                if VIEW in acts and m not in ADMIN_MODULES},
    },
}

#: pre-P4 membership roles → the system role they behave as.
LEGACY_ROLE_MAP = {"admin": "Admin", "manager": "Admin", "member": "Editor"}


def seed_roles(conn, tenant_id: str) -> dict[str, str]:
    """Create (idempotently) the system roles for an organisation. Returns name -> role_id."""
    from sqlalchemy import insert
    import uuid

    roles, rp = t("roles"), t("role_permissions")
    out: dict[str, str] = {}
    for name, spec in SYSTEM_ROLES.items():
        rid = conn.execute(select(roles.c.id).where(
            roles.c.tenant_id == tenant_id, roles.c.name == name)).scalar()
        if rid is None:
            rid = str(uuid.uuid4())
            conn.execute(insert(roles).values(
                id=rid, tenant_id=tenant_id, name=name,
                description=spec["description"], is_system=1))
        # System roles are defined in code, so their permissions are re-synced every time —
        # otherwise a change to MODULES would silently never reach existing organisations.
        from sqlalchemy import delete
        conn.execute(delete(rp).where(rp.c.role_id == rid))
        conn.execute(insert(rp), [{"role_id": rid, "module": m, "action": a}
                                  for m, a in sorted(spec["permissions"]())])
        out[name] = rid
    return out


# ── resolution ──────────────────────────────────────────────────────────────────────────

def permissions_for(conn, user_id: str, tenant_id: str) -> set[tuple[str, str]]:
    """Everything this caller may do in this organisation."""
    if conn.execute(select(t("tenants").c.id).where(
            t("tenants").c.id == tenant_id,
            t("tenants").c.super_admin_user_id == user_id)).first():
        return all_permissions()

    m = conn.execute(select(t("tenant_members").c.role_id, t("tenant_members").c.role)
                     .where(t("tenant_members").c.user_id == user_id,
                            t("tenant_members").c.tenant_id == tenant_id)).mappings().first()
    if m is None:
        return set()                                    # not a member of this org at all

    if m["role_id"]:
        rp = t("role_permissions")
        return {(r["module"], r["action"]) for r in conn.execute(
            select(rp.c.module, rp.c.action).where(rp.c.role_id == m["role_id"])).mappings()}

    # legacy membership: behave as the equivalent system role
    spec = SYSTEM_ROLES.get(LEGACY_ROLE_MAP.get(m["role"], "Viewer"))
    return spec["permissions"]() if spec else set()


def role_label(conn, user_id: str, tenant_id: str) -> str:
    """The name to show for this caller's role in this organisation: "Super Admin" for the
    organisation's owner, else the RBAC role they hold (Admin, Editor, Viewer, or a custom
    role). The membership's legacy `role` column ("member"/"admin") is NOT the real role:
    it says "member" for Admins and Viewers alike, so the sidebar must not show it."""
    if conn.execute(select(t("tenants").c.id).where(
            t("tenants").c.id == tenant_id,
            t("tenants").c.super_admin_user_id == user_id)).first():
        return "Super Admin"
    m = conn.execute(select(t("tenant_members").c.role_id, t("tenant_members").c.role)
                     .where(t("tenant_members").c.user_id == user_id,
                            t("tenant_members").c.tenant_id == tenant_id)).mappings().first()
    if m is None:
        return ""
    if m["role_id"]:
        name = conn.execute(select(t("roles").c.name).where(
            t("roles").c.id == m["role_id"], t("roles").c.tenant_id == tenant_id)).scalar()
        if name:
            return name
    return LEGACY_ROLE_MAP.get(m["role"], "Viewer")


def token_permissions(token_id: str) -> set[tuple[str, str]]:
    """The grants on one scoped API token (#27). Read per request, like a role's."""
    tp = t("api_token_permissions")
    with engine.connect() as conn:
        return {(r["module"], r["action"]) for r in conn.execute(
            select(tp.c.module, tp.c.action).where(tp.c.token_id == token_id)).mappings()}


def load_permissions(user: Principal) -> set[tuple[str, str]]:
    if user.kind == "machine":
        return token_permissions(user.token_id)
    with engine.connect() as conn:
        return permissions_for(conn, user.user_id, user.tenant_id)


def require(module: str, action: str):
    """Dependency factory: 403 unless the caller holds this permission.

    Accepts members and scoped API tokens (#27); guests are still refused.

    Usage:  user: Principal = Depends(require("documents", "publish"))
    """
    if action not in MODULES.get(module, ()):
        raise ValueError(f"unknown permission {module}.{action}")   # fails at import time

    def _dep(user: Principal = Depends(get_member_or_machine)) -> Principal:
        if (module, action) not in load_permissions(user):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"You do not have permission to {action} {MODULE_LABELS.get(module, module)}.")
        return user

    return _dep
