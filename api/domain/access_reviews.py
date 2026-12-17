"""Access review campaigns (#32): the rules that do not need an HTTP request.

* CSV / xlsx rows -> account entries, with every bad row reported by number (never dropped).
* The auto-flags, kept small and documented here (the UI shows the same list):

    ORPHANED         no person in People has this email (service accounts too: they need an owner)
    NO_MFA           MFA is disabled on a non-admin account
    ADMIN_NO_MFA     MFA is disabled on an admin account
    DORMANT_90D      last login more than 90 days before the import (blank = unknown, no flag)
    INACTIVE_PERSON  the matched person is INACTIVE or past their contract end date

* Who reviews: every member holding access_reviews.edit (the project owner, 17 Dec 2026: no per-source or
  per-entry reviewers), and the review-started / reminder mail they get when mail is on.
* The evidence pack as HTML, which render_pdf / render_docx turn into the two downloads.
"""

from __future__ import annotations

import datetime as dt
import html
import re

from sqlalchemy import func, select

from api.core.database import t
from api.core.permissions import permissions_for
from api.domain import email_outbox, email_templates

FLAG_LABELS: dict[str, str] = {
    "ORPHANED": "Orphaned",
    "NO_MFA": "No MFA",
    "ADMIN_NO_MFA": "Admin without MFA",
    "DORMANT_90D": "Dormant 90+ days",
    "INACTIVE_PERSON": "Inactive person",
}
DECISION_LABELS = {"PENDING": "Pending", "APPROVED": "Approved", "REVOKE": "Revoke",
                   "DEFER": "Defer", "ESCALATE": "Escalate"}
STATUS_LABELS = {"DRAFT": "Draft", "IN_PROGRESS": "In progress",
                 "PENDING_ACTIONS": "Pending actions", "COMPLETED": "Completed",
                 "CANCELLED": "Cancelled"}

DORMANT_DAYS = 90
MAX_ROWS = 5000
MAX_ROLES = 50
#: A reviewer hears about a campaign this many days before its due date (and after, while late).
REMINDER_WINDOW_DAYS = 3

#: The columns of the import template, in order. `email` or `account_name` is required per row.
COLUMNS = ("email", "account_name", "roles", "is_admin", "mfa_status", "account_type", "last_login")
_ALIASES = {
    "account": "account_name", "username": "account_name", "user_name": "account_name",
    "login": "account_name", "role": "roles", "admin": "is_admin", "mfa": "mfa_status",
    "type": "account_type", "last_login_at": "last_login", "last_sign_in": "last_login",
    "last_signin": "last_login", "email_address": "email",
}
#: Accepted so a file exported per system can carry its name; the source name is what is stored.
_IGNORED_OK = {"system", "source_name"}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TRUE = {"true", "yes", "y", "1", "admin"}
_FALSE = {"false", "no", "n", "0"}
_MFA_ON = {"enabled", "on", "true", "yes", "y", "1"}
_MFA_OFF = {"disabled", "off", "false", "no", "n", "0"}
_MFA_UNKNOWN = {"unknown", "n/a", "na", "-"}
_USER = {"user", "human", "person"}
_SERVICE = {"service_account", "service account", "service", "svc", "system", "machine"}


class FileError(ValueError):
    """The whole file is unusable (no header we know, no rows, too many rows)."""


def template_csv() -> str:
    """Header plus two placeholder rows. Never real people: example.com only."""
    return ("email,account_name,roles,is_admin,mfa_status,account_type,last_login\n"
            "jane.doe@example.com,,Admin;Billing,yes,enabled,user,2026-11-30\n"
            ",svc-backup,Read-only,no,disabled,service_account,2026-06-01\n")


def norm_header(h: str) -> str:
    key = re.sub(r"[\s\-]+", "_", (h or "").strip().lower())
    return _ALIASES.get(key, key)


def _parse_bool(v: str | None) -> bool:
    s = (v or "").strip().lower()
    if not s or s in _FALSE:
        return False
    if s in _TRUE:
        return True
    raise ValueError(f"is_admin must be yes or no, got {v!r}")


def _parse_mfa(v: str | None) -> str:
    s = (v or "").strip().lower()
    if not s or s in _MFA_UNKNOWN:
        return "UNKNOWN"
    if s in _MFA_ON:
        return "ENABLED"
    if s in _MFA_OFF:
        return "DISABLED"
    raise ValueError(f"mfa_status must be enabled, disabled or unknown, got {v!r}")


def _parse_type(v: str | None) -> str:
    s = (v or "").strip().lower()
    if not s or s in _USER:
        return "USER"
    if s in _SERVICE:
        return "SERVICE_ACCOUNT"
    raise ValueError(f"account_type must be user or service_account, got {v!r}")


def _parse_login(v: str | None, today: dt.date) -> str | None:
    s = (v or "").strip()
    if not s or s.lower() in ("never", "-", "n/a"):
        return None
    try:
        # Excel date cells arrive as "2026-10-09 00:00:00"; CSVs as a date or ISO date-time.
        parsed = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"last_login must be a date like 2026-11-30, got {v!r}") from None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
    if parsed.date() > today + dt.timedelta(days=1):
        raise ValueError(f"last_login {s!r} is in the future")
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_roles(v: str | None) -> list[str]:
    roles = list(dict.fromkeys(r.strip() for r in re.split(r"[;|,]", v or "") if r.strip()))
    if len(roles) > MAX_ROLES:
        raise ValueError(f"more than {MAX_ROLES} roles on one account")
    if any(len(r) > 100 for r in roles):
        raise ValueError("a role name is longer than 100 characters")
    return roles


def _people_by_email(conn, tenant_id: str) -> dict[str, dict]:
    p = t("people")
    return {r["email"].strip().lower(): dict(r) for r in conn.execute(
        select(p.c.id, p.c.full_name, p.c.email, p.c.state, p.c.contract_end_date)
        .where(p.c.tenant_id == tenant_id)).mappings() if r["email"]}


def flags_for(entry: dict, person: dict | None, today: dt.date) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if person is None:
        out.append(("ORPHANED", "No person in People has this email."))
    elif (person.get("state") or "ACTIVE") != "ACTIVE" or (
            person.get("contract_end_date") and person["contract_end_date"][:10] < today.isoformat()):
        out.append(("INACTIVE_PERSON", "The matched person is inactive or past their contract end."))
    if entry["mfa_status"] == "DISABLED":
        if entry["is_admin"]:
            out.append(("ADMIN_NO_MFA", "Admin account without MFA."))
        else:
            out.append(("NO_MFA", "MFA is not enabled."))
    if entry["last_login"]:
        cutoff = (today - dt.timedelta(days=DORMANT_DAYS)).isoformat()
        if entry["last_login"][:10] < cutoff:
            out.append(("DORMANT_90D",
                        f"Last login {entry['last_login'][:10]}, more than {DORMANT_DAYS} days "
                        f"before the import."))
    return out


def parse_accounts(conn, tenant_id: str, headers: list[str], rows: list[dict],
                   today: dt.date | None = None) -> dict:
    """Validate every row and work out its person match and flags. Nothing is written.

    Returns `{"rows": [...], "valid", "invalid", "matched", "flagged", "ignored_columns"}`, one
    item per data row with `row` = its line in the file (the header is line 1) and `error` set
    for a bad row.
    """
    today = today or dt.date.today()
    mapping = {h: norm_header(h) for h in headers if h}
    known = set(mapping.values()) & set(COLUMNS)
    if not ({"email", "account_name"} & known):
        raise FileError("the file needs a header row with an email or account_name column. "
                        f"Recognised columns: {', '.join(COLUMNS)}")
    if not rows:
        raise FileError("that file has a header row but no data rows")
    if len(rows) > MAX_ROWS:
        raise FileError(f"that file has {len(rows)} rows; the limit is {MAX_ROWS} per import")
    ignored = sorted(h for h, k in mapping.items() if k not in COLUMNS and k not in _IGNORED_OK)

    people = _people_by_email(conn, tenant_id)
    seen: dict[str, int] = {}
    out: list[dict] = []
    for i, raw in enumerate(rows, start=2):
        vals = {}
        for h, k in mapping.items():
            if k in COLUMNS and vals.get(k) is None:
                vals[k] = raw.get(h)
        item: dict = {"row": i, "email": None, "account_name": None, "roles": [],
                      "is_admin": False, "mfa_status": "UNKNOWN", "account_type": "USER",
                      "last_login": None, "person_id": None, "person_name": None,
                      "flags": [], "error": None}
        try:
            email = (vals.get("email") or "").strip().lower() or None
            name = (vals.get("account_name") or "").strip() or None
            if not email and not name:
                raise ValueError("needs an email or an account_name")
            if email and not _EMAIL_RE.match(email):
                raise ValueError(f"{email!r} is not a valid email address")
            if name and len(name) > 200:
                raise ValueError("account_name is longer than 200 characters")
            key = email or name.lower()
            if key in seen:
                raise ValueError(f"same account as row {seen[key]}")
            seen[key] = i
            item.update(email=email, account_name=name,
                        roles=_parse_roles(vals.get("roles")),
                        is_admin=_parse_bool(vals.get("is_admin")),
                        mfa_status=_parse_mfa(vals.get("mfa_status")),
                        account_type=_parse_type(vals.get("account_type")),
                        last_login=_parse_login(vals.get("last_login"), today))
            person = people.get(email) if email else None
            if person:
                item.update(person_id=person["id"], person_name=person["full_name"])
            item["flags"] = flags_for(item, person, today)
        except ValueError as e:
            item.update(error=str(e), email=item["email"] or (vals.get("email") or None),
                        account_name=item["account_name"] or (vals.get("account_name") or None))
        out.append(item)
    good = [r for r in out if not r["error"]]
    return {"rows": out, "total": len(out), "valid": len(good), "invalid": len(out) - len(good),
            "matched": sum(1 for r in good if r["person_id"]),
            "flagged": sum(1 for r in good if r["flags"]),
            "ignored_columns": ignored}


# ── reviewers and mail ──────────────────────────────────────────────────────────────────

def reviewers(conn, tenant_id: str) -> list[dict]:
    """Active logins of this organisation that may decide entries (access_reviews.edit)."""
    m, u = t("tenant_members"), t("users")
    rows = conn.execute(select(u.c.id, u.c.email).join(m, m.c.user_id == u.c.id)
                        .where(m.c.tenant_id == tenant_id, u.c.status == "active")).mappings()
    return [dict(r) for r in rows
            if ("access_reviews", "edit") in permissions_for(conn, r["id"], tenant_id)]


def queue_started_mail(conn, tenant_id: str, campaign: dict, entry_count: int) -> int:
    """One "review started" mail per reviewer. A no-op (0) when mail is off."""
    subject, body = email_templates.access_review_started(
        campaign["name"], (campaign.get("due_at") or "")[:10] or None, campaign["id"], entry_count)
    n = 0
    for r in reviewers(conn, tenant_id):
        n += email_outbox.enqueue(
            conn, tenant_id=tenant_id, recipient=r["email"], subject=subject, body=body,
            template="access_review_started",
            dedupe_key=f"access_review_started:{campaign['id']}:{r['id']}",
            entity_type="access_review_campaign", entity_id=campaign["id"])
    return n


def queue_reminders(conn, tenant_id: str, today: str | None = None) -> int:
    """Scheduler: remind reviewers of IN_PROGRESS campaigns due within the window (or late)
    that still have undecided entries. Once per reviewer per due date: moving the due date
    re-arms it. A no-op when mail is off (enqueue writes nothing)."""
    today = today or dt.date.today().isoformat()
    horizon = (dt.date.fromisoformat(today) + dt.timedelta(days=REMINDER_WINDOW_DAYS)).isoformat()
    c, e = t("access_review_campaigns"), t("access_review_entries")
    due = conn.execute(
        select(c.c.id, c.c.name, c.c.due_at, func.count(e.c.id).label("pending"))
        .join(e, (e.c.campaign_id == c.c.id) & (e.c.decision == "PENDING"))
        .where(c.c.tenant_id == tenant_id, c.c.status == "IN_PROGRESS",
               c.c.due_at.isnot(None), func.substr(c.c.due_at, 1, 10) <= horizon)
        .group_by(c.c.id, c.c.name, c.c.due_at)).mappings().all()
    if not due:
        return 0
    people = reviewers(conn, tenant_id)
    n = 0
    for camp in due:
        due_on = camp["due_at"][:10]
        subject, body = email_templates.access_review_reminder(
            camp["name"], due_on, camp["id"], camp["pending"])
        for r in people:
            n += email_outbox.enqueue(
                conn, tenant_id=tenant_id, recipient=r["email"], subject=subject, body=body,
                template="access_review_reminder",
                dedupe_key=f"access_review_reminder:{camp['id']}:{r['id']}:{due_on}",
                entity_type="access_review_campaign", entity_id=camp["id"])
    return n


# ── evidence pack ───────────────────────────────────────────────────────────────────────

def _e(v) -> str:
    return html.escape(str(v)) if v not in (None, "") else "—"


def _day(v: str | None) -> str:
    return v[:10] if v else "—"


def pack_html(*, campaign: dict, owner_name: str | None, sources: list[dict],
              entries: list[dict], history: list[dict], generated_at: str,
              generated_by: str | None) -> str:
    """The body of the access-review pack (everything under the letterhead and title).

    Plain tables (no thead: the sanitiser drops it) and headings only: the same HTML feeds xhtml2pdf and the DOCX walker, and is
    stored as a GENERATED document version, so it must survive the document sanitiser.
    """
    counts: dict[str, int] = {}
    flag_counts: dict[str, int] = {}
    for en in entries:
        counts[en["decision"]] = counts.get(en["decision"], 0) + 1
        for f in en["flags"]:
            flag_counts[f["code"]] = flag_counts.get(f["code"], 0) + 1
    revokes = [en for en in entries if en["decision"] == "REVOKE"]
    actioned = sum(1 for en in revokes if en["revocation_actioned_at"])

    p = [f"<p>Access review campaign evidence pack. Generated {_e(generated_at[:16].replace('T', ' '))} UTC"
         f"{' by ' + _e(generated_by) if generated_by else ''}.</p>"]
    p.append("<h2>Campaign</h2><table><tbody>")
    for label, value in (("Name", campaign["name"]), ("Description", campaign.get("description")),
                         ("Status", STATUS_LABELS.get(campaign["status"], campaign["status"])),
                         ("Owner", owner_name), ("Started", _day(campaign.get("started_at"))),
                         ("Due", _day(campaign.get("due_at"))),
                         ("Completed", _day(campaign.get("completed_at")))):
        p.append(f"<tr><th>{label}</th><td>{_e(value)}</td></tr>")
    p.append("</tbody></table>")

    p.append("<h2>Sources</h2>")
    if sources:
        p.append("<table><tbody><tr><th>Source</th><th>File</th><th>SHA-256</th>"
                 "<th>Imported</th><th>Accounts</th></tr>")
        for s in sources:
            p.append(f"<tr><td>{_e(s['name'])}</td><td>{_e(s.get('file_name'))}</td>"
                     f"<td>{_e(s.get('sha256'))}</td><td>{_e(_day(s.get('imported_at')))}</td>"
                     f"<td>{s.get('entry_count', 0)}</td></tr>")
        p.append("</tbody></table>")
    else:
        p.append("<p>No sources were imported.</p>")

    p.append("<h2>Outcome</h2><table><tbody><tr><th>Decision</th><th>Accounts</th></tr>")
    for d in ("APPROVED", "REVOKE", "DEFER", "ESCALATE", "PENDING"):
        p.append(f"<tr><td>{DECISION_LABELS[d]}</td><td>{counts.get(d, 0)}</td></tr>")
    p.append(f"<tr><td><strong>Total</strong></td><td><strong>{len(entries)}</strong></td></tr>")
    p.append("</tbody></table>")
    p.append(f"<p>Revoke decisions actioned in the source system: {actioned} of {len(revokes)}.</p>")
    if flag_counts:
        p.append("<p>Flags raised at import: " + ", ".join(
            f"{_e(FLAG_LABELS.get(k, k))} {v}" for k, v in sorted(flag_counts.items())) + ".</p>")

    p.append("<h2>Accounts and decisions</h2>")
    if entries:
        p.append("<table><tbody><tr><th>Account</th><th>Access</th><th>Flags</th>"
                 "<th>Decision</th><th>Revocation</th></tr>")
        for en in entries:
            account = _e(en.get("email") or en.get("account_name"))
            who = _e(en.get("person_name")) if en.get("person_name") else "No matching person"
            access = (f"{_e(', '.join(en['roles']) if en['roles'] else None)}<br/>"
                      f"{'Admin' if en['is_admin'] else 'Not admin'} · MFA "
                      f"{(en.get('mfa_status') or 'UNKNOWN').lower()} · "
                      f"{'Service account' if en['account_type'] == 'SERVICE_ACCOUNT' else 'User'}<br/>"
                      f"Last login {_e(_day(en.get('last_login')))}")
            flags = ", ".join(_e(FLAG_LABELS.get(f["code"], f["code"])) for f in en["flags"]) or "—"
            decision = f"<strong>{DECISION_LABELS.get(en['decision'], en['decision'])}</strong>"
            if en["decision"] != "PENDING":
                decision += (f"<br/>{_e(en.get('decided_by_name'))}, {_e(_day(en.get('decided_at')))}"
                             f"<br/>{_e(en.get('decision_note'))}")
            if en["decision"] == "REVOKE":
                revocation = (f"Actioned {_e(_day(en['revocation_actioned_at']))} by "
                              f"{_e(en.get('actioned_by_name'))}<br/>{_e(en.get('revocation_note'))}"
                              if en["revocation_actioned_at"] else "Not yet actioned")
            else:
                revocation = "—"
            p.append(f"<tr><td>{account}<br/>{who}<br/>{_e(en.get('source_name'))}</td>"
                     f"<td>{access}</td><td>{flags}</td><td>{decision}</td><td>{revocation}</td></tr>")
        p.append("</tbody></table>")
    else:
        p.append("<p>No accounts.</p>")

    p.append("<h2>Decision history</h2>")
    if history:
        p.append("<p>Every decision as recorded, oldest first. History rows are append-only: a "
                 "changed decision adds a row and never edits an earlier one.</p>")
        p.append("<table><tbody><tr><th>When (UTC)</th><th>Account</th><th>Decision</th>"
                 "<th>By</th><th>Note</th></tr>")
        for h in history:
            p.append(f"<tr><td>{_e((h['decided_at'] or '')[:16].replace('T', ' '))}</td>"
                     f"<td>{_e(h.get('account'))}</td>"
                     f"<td>{DECISION_LABELS.get(h['decision'], h['decision'])}</td>"
                     f"<td>{_e(h.get('decided_by_name'))}</td><td>{_e(h.get('note'))}</td></tr>")
        p.append("</tbody></table>")
    else:
        p.append("<p>No decisions were recorded.</p>")
    return "\n".join(p)
