"""Employee access register (#85): the rules that do not need an HTTP request.

* Vocabularies mirroring the CHECK constraints of the "1.6.0 #85" section of db/schema.sql.
* The grant history: every create, edit and status change writes one append-only
  `application_access_events` row. Field changes stay in that table (it is the register's own
  evidence); activity_log and webhooks only ever get ids and counts, never names or emails.
* CSV / xlsx import with reconcile: each row is matched to a live grant of the application by
  its lower-cased account name, and the preview says what applying would do: new, changed,
  unchanged, and live grants missing from the file (proposed PENDING_REVOKE).
* The access-review link (Decision 8, 29 Dec 2026), for entries built from the register only:
  a REVOKE decision moves the grant to PENDING_REVOKE, "revocation actioned" to REVOKED, and a
  REVOKE changed to any other decision before it is actioned puts the grant back to ACTIVE.
  Entries from a CSV / xlsx upload have no link row and nothing here touches them.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid

from sqlalchemy import func, insert, select, update

from api.core import webhooks
from api.core.database import t
from api.core.util import now_iso
from api.domain import access_reviews as ar

GRANT_STATUSES = ("ACTIVE", "PENDING_REVOKE", "REVOKED")
LIVE = ("ACTIVE", "PENDING_REVOKE")
PRIVILEGE_LEVELS = ("STANDARD", "PRIVILEGED", "ADMIN")
ACCESS_TYPES = ("USER", "SERVICE_ACCOUNT", "SHARED", "TEMPORARY")
MFA_STATUSES = ("ENABLED", "DISABLED", "UNKNOWN")
CRITICALITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
AUTH_METHODS = ("SSO", "LDAP_AD", "LOCAL", "OTHER")
APP_STATUSES = ("ACTIVE", "RETIRED")
SOURCES = ("MANUAL", "IMPORT", "ACCESS_REVIEW")

STATUS_LABELS = {"ACTIVE": "Active", "PENDING_REVOKE": "Pending revoke", "REVOKED": "Revoked"}
PRIVILEGE_LABELS = {"STANDARD": "Standard", "PRIVILEGED": "Privileged", "ADMIN": "Admin"}
ACCESS_TYPE_LABELS = {"USER": "User", "SERVICE_ACCOUNT": "Service account", "SHARED": "Shared",
                      "TEMPORARY": "Temporary"}

#: The grant columns an edit or an import may change, in display order.
GRANT_FIELDS = ("person_id", "account_name", "email", "role", "privilege_level", "access_type",
                "mfa_status", "last_login", "granted_at", "expires_at", "notes")

#: `connector_ref` of an access_review_sources row built from the register.
REF_PREFIX = "register:"

MAX_ROWS = ar.MAX_ROWS

# ── import columns ──────────────────────────────────────────────────────────────────────
#: The import template's columns, in order: access reviews' account columns, plus the
#: register's own. `account_name` or `email` is required per row.
IMPORT_COLUMNS = ("account_name", "email", "role", "privilege_level", "access_type",
                  "mfa_status", "last_login", "granted_at", "expires_at", "notes")
_ALIASES = {
    "roles": "role", "account": "account_name", "username": "account_name",
    "user_name": "account_name", "login": "account_name", "email_address": "email",
    "privilege": "privilege_level", "level": "privilege_level", "account_type": "access_type",
    "type": "access_type", "mfa": "mfa_status", "last_login_at": "last_login",
    "last_sign_in": "last_login", "last_signin": "last_login", "granted": "granted_at",
    "granted_on": "granted_at", "expires": "expires_at", "expiry": "expires_at",
    "expires_on": "expires_at", "note": "notes",
}
#: Read but not stored: `is_admin` is how an access-review export says ADMIN.
_EXTRA_OK = {"is_admin", "admin", "system", "source_name", "application"}
_PRIV = {"standard": "STANDARD", "user": "STANDARD", "normal": "STANDARD",
         "privileged": "PRIVILEGED", "elevated": "PRIVILEGED", "power user": "PRIVILEGED",
         "admin": "ADMIN", "administrator": "ADMIN", "superuser": "ADMIN", "root": "ADMIN"}
_ACCESS = {"user": "USER", "human": "USER", "person": "USER",
           "service_account": "SERVICE_ACCOUNT", "service account": "SERVICE_ACCOUNT",
           "service": "SERVICE_ACCOUNT", "svc": "SERVICE_ACCOUNT", "system": "SERVICE_ACCOUNT",
           "machine": "SERVICE_ACCOUNT", "shared": "SHARED", "generic": "SHARED",
           "temporary": "TEMPORARY", "temp": "TEMPORARY", "contractor": "TEMPORARY"}


class FileError(ValueError):
    """The whole file is unusable (no header we know, no rows, too many rows)."""


def norm_header(h: str) -> str:
    key = re.sub(r"[\s\-]+", "_", (h or "").strip().lower())
    return _ALIASES.get(key, key)


def template_columns() -> list[dict]:
    """For xlsx_io.build_template. Labels are the keys, so a returned template maps 1:1."""
    help_ = {
        "account_name": "The login on the application. Required unless email is given.",
        "email": "Matched to People by email (case-insensitive).",
        "role": "The role or group the account holds on the application.",
        "privilege_level": "standard, privileged or admin. Blank: standard.",
        "access_type": "user, service_account, shared or temporary. Blank: user.",
        "mfa_status": "enabled, disabled or unknown.",
        "last_login": "A date like 2026-11-30.",
        "granted_at": "A date like 2026-01-15.",
        "expires_at": "For temporary access: the date it should end.",
        "notes": "Free text.",
    }
    return [{"key": c, "label": c, "help": help_[c], "required": c == "account_name"}
            for c in IMPORT_COLUMNS]


def _parse_choice(v: str | None, table: dict[str, str], allowed: tuple[str, ...], what: str,
                  default: str) -> str:
    s = (v or "").strip()
    if not s:
        return default
    if s.upper() in allowed:
        return s.upper()
    hit = table.get(s.lower())
    if hit is None:
        raise ValueError(f"{what} must be one of {', '.join(a.lower() for a in allowed)}, got {v!r}")
    return hit


def _parse_day(v: str | None, what: str) -> str | None:
    s = (v or "").strip()
    if not s or s.lower() in ("-", "n/a", "never"):
        return None
    try:
        return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError:
        raise ValueError(f"{what} must be a date like 2026-11-30, got {v!r}") from None


def parse_import(conn, tenant_id: str, headers: list[str], rows: list[dict],
                 today: dt.date | None = None) -> dict:
    """Validate every row and work out its person match and flags. Nothing is written.

    `columns` in the result is the set of register fields the file carries: an import never
    blanks a field the file did not include.
    """
    today = today or dt.date.today()
    mapping = {h: norm_header(h) for h in headers if h}
    known = set(mapping.values())
    if not ({"email", "account_name"} & known):
        raise FileError("the file needs a header row with an account_name or email column. "
                        f"Recognised columns: {', '.join(IMPORT_COLUMNS)}")
    if not rows:
        raise FileError("that file has a header row but no data rows")
    if len(rows) > MAX_ROWS:
        raise FileError(f"that file has {len(rows)} rows; the limit is {MAX_ROWS} per import")
    columns = set(known) & set(IMPORT_COLUMNS)
    if {"is_admin", "admin"} & known:
        columns.add("privilege_level")
    if "email" in columns:
        columns.add("person_id")
    ignored = sorted(h for h, k in mapping.items() if k not in IMPORT_COLUMNS and k not in _EXTRA_OK)

    people = ar._people_by_email(conn, tenant_id)
    seen: dict[str, int] = {}
    out: list[dict] = []
    for i, raw in enumerate(rows, start=2):
        vals: dict = {}
        for h, k in mapping.items():
            if vals.get(k) is None:
                vals[k] = raw.get(h)
        item: dict = {"row": i, "account_name": None, "email": None, "role": None,
                      "privilege_level": "STANDARD", "access_type": "USER", "mfa_status": "UNKNOWN",
                      "last_login": None, "granted_at": None, "expires_at": None, "notes": None,
                      "person_id": None, "person_name": None, "flags": [], "error": None}
        try:
            email = (vals.get("email") or "").strip().lower() or None
            name = (vals.get("account_name") or "").strip() or email
            if not name:
                raise ValueError("needs an account_name or an email")
            if email and not ar._EMAIL_RE.match(email):
                raise ValueError(f"{email!r} is not a valid email address")
            if len(name) > 200:
                raise ValueError("account_name is longer than 200 characters")
            key = name.lower()
            if key in seen:
                raise ValueError(f"same account as row {seen[key]}")
            seen[key] = i
            role = (vals.get("role") or "").strip() or None
            if role and len(role) > 200:
                raise ValueError("role is longer than 200 characters")
            level = vals.get("privilege_level")
            if not (level or "").strip() and ar._parse_bool(vals.get("is_admin") or vals.get("admin")):
                level = "admin"
            item.update(
                account_name=name, email=email, role=role,
                privilege_level=_parse_choice(level, _PRIV, PRIVILEGE_LEVELS, "privilege_level", "STANDARD"),
                access_type=_parse_choice(vals.get("access_type"), _ACCESS, ACCESS_TYPES, "access_type", "USER"),
                mfa_status=ar._parse_mfa(vals.get("mfa_status")),
                last_login=ar._parse_login(vals.get("last_login"), today),
                granted_at=_parse_day(vals.get("granted_at"), "granted_at"),
                expires_at=_parse_day(vals.get("expires_at"), "expires_at"),
                notes=(vals.get("notes") or "").strip()[:2000] or None)
            person = people.get(email) if email else None
            if person:
                item.update(person_id=person["id"], person_name=person["full_name"])
            item["flags"] = ar.flags_for(
                {"mfa_status": item["mfa_status"], "is_admin": item["privilege_level"] == "ADMIN",
                 "last_login": item["last_login"]}, person, today)
        except ValueError as e:
            item.update(error=str(e),
                        account_name=item["account_name"] or (vals.get("account_name") or None),
                        email=item["email"] or (vals.get("email") or None))
        out.append(item)
    good = [r for r in out if not r["error"]]
    return {"rows": out, "columns": sorted(columns), "total": len(out), "valid": len(good),
            "invalid": len(out) - len(good), "matched": sum(1 for r in good if r["person_id"]),
            "flagged": sum(1 for r in good if r["flags"]), "ignored_columns": ignored}


def live_grants(conn, tenant_id: str, application_id: str, *, lock: bool = False) -> dict[str, dict]:
    """The application's non-revoked grants, keyed by lower-cased account name."""
    g = t("application_access_grants")
    stmt = select(g).where(g.c.tenant_id == tenant_id, g.c.application_id == application_id,
                           g.c.status.in_(LIVE))
    if lock:
        stmt = stmt.with_for_update()
    return {r["account_name"].lower(): dict(r) for r in conn.execute(stmt).mappings()}


def reconcile(parsed: dict, existing: dict[str, dict]) -> dict:
    """Compare a parsed file with the application's live grants. Pure: writes nothing.

    Each valid row gets `action` new / changed / unchanged (with `grant_id` and `changes`
    {field: [old, new]} when it matched). `missing` lists the live grants the file does not
    mention: an ACTIVE one is proposed for PENDING_REVOKE, an already pending one stays as is.
    """
    cols = [c for c in GRANT_FIELDS if c in parsed["columns"] and c != "account_name"]
    seen: set[str] = set()
    counts = {"new": 0, "changed": 0, "unchanged": 0}
    for r in parsed["rows"]:
        if r["error"]:
            r["action"] = "error"
            continue
        key = r["account_name"].lower()
        seen.add(key)
        cur = existing.get(key)
        if cur is None:
            r.update(action="new", grant_id=None, changes={})
        else:
            changes = {c: [cur[c], r[c]] for c in cols if (cur[c] or None) != (r[c] or None)}
            # Never unlink a person the register already knows just because the file's email
            # matched nobody: a person link is cleared by hand, not by an import.
            if "person_id" in changes and not r["person_id"]:
                changes.pop("person_id")
            if cur["account_name"] != r["account_name"]:
                changes["account_name"] = [cur["account_name"], r["account_name"]]
            r.update(action="changed" if changes else "unchanged", grant_id=cur["id"],
                     changes=changes, status=cur["status"])
        counts[r["action"]] += 1
    missing = [{"grant_id": g["id"], "account_name": g["account_name"], "email": g["email"],
                "role": g["role"], "status": g["status"],
                "proposed": "PENDING_REVOKE" if g["status"] == "ACTIVE" else None}
               for k, g in sorted(existing.items()) if k not in seen]
    return {**parsed, **counts, "missing": missing,
            "to_pending_revoke": sum(1 for m in missing if m["proposed"])}


# ── history ─────────────────────────────────────────────────────────────────────────────

def write_event(conn, tenant_id: str, grant_id: str, kind: str, *, from_status: str | None = None,
                to_status: str | None = None, field_changes: dict | None = None,
                actor_user_id: str | None = None, entry_id: str | None = None,
                reason: str | None = None) -> None:
    conn.execute(insert(t("application_access_events")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, grant_id=grant_id, kind=kind,
        from_status=from_status, to_status=to_status, field_changes=field_changes or {},
        actor_user_id=actor_user_id, access_review_entry_id=entry_id, reason=reason,
        created_at=now_iso()))


def set_status(conn, tenant_id: str, grant: dict, to_status: str, *, actor_user_id: str | None,
               reason: str | None, entry_id: str | None = None, campaign_id: str | None = None,
               revoked_at: str | None = None) -> bool:
    """Move a grant to `to_status` with its event (and the webhook on REVOKED). False when it is
    already there, so a caller never writes an empty event."""
    if grant["status"] == to_status:
        return False
    now = now_iso()
    vals: dict = {"status": to_status, "updated_by_user_id": actor_user_id, "updated_at": now}
    vals["revoked_at"] = (revoked_at or now) if to_status == "REVOKED" else None
    g = t("application_access_grants")
    conn.execute(update(g).where(g.c.id == grant["id"], g.c.tenant_id == tenant_id).values(**vals))
    write_event(conn, tenant_id, grant["id"], "STATUS", from_status=grant["status"],
                to_status=to_status, actor_user_id=actor_user_id, entry_id=entry_id, reason=reason)
    if to_status == "REVOKED":
        data = {"grant_id": grant["id"], "application_id": grant["application_id"],
                "person_id": grant.get("person_id")}
        if entry_id:
            data.update(access_review_entry_id=entry_id, campaign_id=campaign_id)
        webhooks.emit(conn, tenant_id=tenant_id, event_type="access_grant.revoked", data=data)
    grant.update(vals)
    return True


def is_privileged(grant: dict, privileged_roles: list[str] | None) -> bool:
    if grant.get("privilege_level") in ("PRIVILEGED", "ADMIN"):
        return True
    role = (grant.get("role") or "").strip().lower()
    return bool(role) and role in {r.strip().lower() for r in (privileged_roles or [])}


def person_inactive(person: dict | None, today: str | None = None) -> bool:
    """v_people_effective_state's rule: INACTIVE, or past the contract end date."""
    if not person:
        return False
    today = today or dt.date.today().isoformat()
    end = person.get("contract_end_date")
    return person.get("state") == "INACTIVE" or bool(end and end[:10] < today)


# ── access reviews ──────────────────────────────────────────────────────────────────────

def linked_grant(conn, tenant_id: str, entry_id: str, *, lock: bool = True) -> dict | None:
    """The register grant an access-review entry was built from, or None (a CSV entry)."""
    link, g = t("application_access_review_links"), t("application_access_grants")
    stmt = (select(g).join(link, (link.c.grant_id == g.c.id) & (link.c.tenant_id == g.c.tenant_id))
            .where(link.c.entry_id == entry_id, link.c.tenant_id == tenant_id))
    if lock:
        stmt = stmt.with_for_update(of=g)
    row = conn.execute(stmt).mappings().first()
    return dict(row) if row else None


def _last_status_event(conn, tenant_id: str, grant_id: str) -> dict | None:
    ev = t("application_access_events")
    row = conn.execute(select(ev.c.to_status, ev.c.access_review_entry_id).where(
        ev.c.tenant_id == tenant_id, ev.c.grant_id == grant_id, ev.c.kind == "STATUS")
        .order_by(ev.c.seq.desc()).limit(1)).mappings().first()
    return dict(row) if row else None


def on_decision(conn, tenant_id: str, *, entry_id: str, campaign_id: str, decision: str,
                note: str | None, actor_user_id: str | None) -> str | None:
    """Mirror a decision on a register-sourced entry into its grant. Returns the grant's new
    status when it changed, else None (CSV entries always None)."""
    grant = linked_grant(conn, tenant_id, entry_id)
    if grant is None or grant["status"] == "REVOKED":
        return None
    if decision == "REVOKE":
        if set_status(conn, tenant_id, grant, "PENDING_REVOKE", actor_user_id=actor_user_id,
                      reason=note, entry_id=entry_id, campaign_id=campaign_id):
            return "PENDING_REVOKE"
        return None
    # Only undo a PENDING_REVOKE this entry caused: one set by an import reconcile, or by another
    # campaign, is not this reviewer's to withdraw.
    last = _last_status_event(conn, tenant_id, grant["id"])
    if (grant["status"] == "PENDING_REVOKE" and last and last["to_status"] == "PENDING_REVOKE"
            and last["access_review_entry_id"] == entry_id):
        set_status(conn, tenant_id, grant, "ACTIVE", actor_user_id=actor_user_id,
                   reason=note or f"Access review decision changed to {decision.lower()}",
                   entry_id=entry_id, campaign_id=campaign_id)
        return "ACTIVE"
    return None


def on_revoke_actioned(conn, tenant_id: str, *, entry_id: str, campaign_id: str, note: str,
                       actioned_at: str, actor_user_id: str | None) -> str | None:
    grant = linked_grant(conn, tenant_id, entry_id)
    if grant is None:
        return None
    if set_status(conn, tenant_id, grant, "REVOKED", actor_user_id=actor_user_id, reason=note,
                  entry_id=entry_id, campaign_id=campaign_id, revoked_at=actioned_at):
        return "REVOKED"
    return None


def entries_from_grants(conn, tenant_id: str, grants: list[dict],
                        today: dt.date | None = None) -> list[dict]:
    """Access-review entry values for each grant, flagged by the access-review rules. The
    person comes from the grant's own link (the register's match is authoritative)."""
    today = today or dt.date.today()
    p = t("people")
    ids = [g["person_id"] for g in grants if g["person_id"]]
    people = {r["id"]: dict(r) for r in conn.execute(
        select(p.c.id, p.c.state, p.c.contract_end_date).where(
            p.c.tenant_id == tenant_id, p.c.id.in_(ids or [""]))).mappings()}
    out = []
    for g in grants:
        entry = {"person_id": g["person_id"], "email": (g["email"] or "").lower() or None,
                 "account_name": g["account_name"], "roles": [g["role"]] if g["role"] else [],
                 "is_admin": g["privilege_level"] == "ADMIN", "mfa_status": g["mfa_status"],
                 "account_type": "SERVICE_ACCOUNT" if g["access_type"] == "SERVICE_ACCOUNT" else "USER",
                 "last_login": g["last_login"], "grant_id": g["id"]}
        entry["flags"] = ar.flags_for(entry, people.get(g["person_id"]), today)
        out.append(entry)
    return out


def last_reviews(conn, tenant_id: str, application_ids: list[str]) -> dict[str, str]:
    """When each application was last covered by a closed campaign built from the register."""
    if not application_ids:
        return {}
    s, c = t("access_review_sources"), t("access_review_campaigns")
    refs = {f"{REF_PREFIX}{a}": a for a in application_ids}
    rows = conn.execute(
        select(s.c.connector_ref, func.max(func.coalesce(c.c.completed_at, c.c.updated_at)))
        .join(c, (c.c.id == s.c.campaign_id) & (c.c.tenant_id == s.c.tenant_id))
        .where(s.c.tenant_id == tenant_id, s.c.connector_ref.in_(list(refs)),
               c.c.status.in_(("PENDING_ACTIONS", "COMPLETED")))
        .group_by(s.c.connector_ref)).all()
    return {refs[r[0]]: r[1] for r in rows}
