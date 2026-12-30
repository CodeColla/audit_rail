"""Custom Fleet / osquery checks (#92): the database side.

A custom check is a `custom_host_checks` row that owns exactly one `control_tests` row
(`test_key = 'custom_fleet.<slug>'`), so links, exceptions, the interval, the owner, findings,
drift alerts and the run history are the built-in tests' own machinery. The query is pushed to
the BUNDLED Fleet only (Decision 7) as a global policy named CUSTOM_PREFIX + slug, by the
connector's sync (`fleet.apply_custom_checks`, every 15 minutes) or at once by `push_now`.
Per-host results come back as `host_check_results` rows with `check_key = 'custom.<slug>'`.

The two Fleet reconciles never touch each other's policies: the pack's stale filter deletes
names starting with "AuditRail · " (fleet_packs.NAME_PREFIX), which "AuditRail custom · " does
not, and the custom reconcile only ever deletes names starting with CUSTOM_PREFIX.

Deleting a check keeps a tombstone (deleted_at, disabled): its control test keeps its runs and
evidence; the Fleet policy and the host results go. Every query change appends a
`custom_host_check_versions` row: the record of exactly what SQL ran on hosts, and when.

Fleet push state, per check: `fleet_synced_at` is cleared by any change Fleet must hear about
(query, platforms, text, enabled), so NULL means "pending"; a push sets it and the policy id.
"""

from __future__ import annotations

import re
import uuid

from sqlalchemy import and_, delete, insert, select
from sqlalchemy import update as sa_update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import now_iso
from api.domain import fleet_packs, osquery_guard

CUSTOM_PREFIX = "AuditRail custom · "
TEST_KEY_PREFIX = "custom_fleet."
CHECK_KEY_PREFIX = "custom."
SLUG_RE = re.compile(r"^[a-z0-9_]{3,48}$")
PLATFORMS = ("linux", "windows", "darwin")
PLATFORM_LABEL = {"linux": "Linux", "windows": "Windows", "darwin": "macOS"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
DEFAULT_INTERVAL_MINUTES = 1440

# The pack reconcile deletes by NAME_PREFIX; if the two prefixes ever overlapped, a pack sync
# would delete every custom check from Fleet.
assert not CUSTOM_PREFIX.startswith(fleet_packs.NAME_PREFIX)
assert not fleet_packs.NAME_PREFIX.startswith(CUSTOM_PREFIX)


class CustomCheckError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


def is_custom_key(test_key: str | None) -> bool:
    return bool(test_key) and test_key.startswith(TEST_KEY_PREFIX)


def test_key(slug: str) -> str:
    return TEST_KEY_PREFIX + slug


def check_key(slug: str) -> str:
    return CHECK_KEY_PREFIX + slug


def fleet_name(slug: str) -> str:
    return CUSTOM_PREFIX + slug


def slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", (name or "").lower()).strip("_")[:48].strip("_")
    return s if len(s) >= 3 else (s + "_check")[:48]


def clean_platforms(values) -> list[str]:
    vals = sorted({str(v).lower() for v in (values or [])})
    if not vals:
        raise CustomCheckError("choose at least one operating system")
    bad = [v for v in vals if v not in PLATFORMS]
    if bad:
        raise CustomCheckError(f"unknown operating system {', '.join(bad)}: use linux, windows or darwin")
    return vals


def fleet_platform(platforms: list[str]) -> str:
    """Fleet's comma list ("darwin,linux")."""
    return ",".join(sorted(platforms))


def policy_payload(chk: dict) -> dict:
    return {"name": fleet_name(chk["slug"]), "query": chk["query"],
            "description": (chk.get("description") or chk["name"])[:1000],
            "resolution": chk.get("resolution") or "", "platform": fleet_platform(chk["platforms"])}


# ── reads ───────────────────────────────────────────────────────────────────────────────

def _base():
    chc, ct = t("custom_host_checks"), t("control_tests")
    return chc, ct, (select(chc, ct.c.interval_minutes, ct.c.owner_person_id, ct.c.auto_create_finding,
                            ct.c.finding_due_days, ct.c.last_result, ct.c.last_run_at, ct.c.test_key)
                     .select_from(chc.join(ct, and_(ct.c.id == chc.c.control_test_id,
                                                    ct.c.tenant_id == chc.c.tenant_id))))


def get(conn, tenant_id: str, check_id: str) -> dict | None:
    chc, _ct, stmt = _base()
    r = conn.execute(stmt.where(chc.c.id == check_id, chc.c.tenant_id == tenant_id)).mappings().first()
    return dict(r) if r else None


def by_test(conn, tenant_id: str, test_id: str) -> dict | None:
    chc, _ct, stmt = _base()
    r = conn.execute(stmt.where(chc.c.control_test_id == test_id, chc.c.tenant_id == tenant_id)
                     ).mappings().first()
    return dict(r) if r else None


def list_checks(conn, tenant_id: str, *, include_deleted: bool = False) -> list[dict]:
    chc, _ct, stmt = _base()
    stmt = stmt.where(chc.c.tenant_id == tenant_id)
    if not include_deleted:
        stmt = stmt.where(chc.c.deleted_at.is_(None))
    return [dict(r) for r in conn.execute(stmt.order_by(chc.c.name, chc.c.slug)).mappings()]


def fleet_status(chk: dict) -> str:
    """SYNCED | PENDING | ERROR | REMOVAL_PENDING | OFF."""
    if chk["enabled"]:
        if chk["fleet_sync_error"]:
            return "ERROR"
        return "SYNCED" if chk["fleet_synced_at"] and chk["fleet_policy_id"] else "PENDING"
    return "REMOVAL_PENDING" if chk["fleet_policy_id"] else "OFF"


def versions(conn, tenant_id: str, check_id: str) -> list[dict]:
    v, users = t("custom_host_check_versions"), t("users")
    rows = [dict(r) for r in conn.execute(
        select(v, users.c.full_name.label("changed_by_name"))
        .select_from(v.outerjoin(users, users.c.id == v.c.changed_by_user_id))
        .where(v.c.tenant_id == tenant_id, v.c.check_id == check_id)
        .order_by(v.c.seq)).mappings()]
    for i, r in enumerate(rows, 1):
        r["version"] = i
    return rows


def host_results(conn, tenant_id: str, chk: dict, connector_ids: list[str] | None = None) -> list[dict]:
    """The check's latest result on every non-removed host of its platforms."""
    ih, hc = t("integration_hosts"), t("host_check_results")
    stmt = (select(hc.c.result, hc.c.checked_at, hc.c.first_failed_at, ih.c.id.label("host_id"),
                   ih.c.hostname, ih.c.external_id, ih.c.platform, ih.c.os_version, ih.c.connector_id,
                   ih.c.status.label("host_status"))
            .select_from(hc.join(ih, and_(ih.c.id == hc.c.host_id, ih.c.tenant_id == hc.c.tenant_id)))
            .where(hc.c.tenant_id == tenant_id, hc.c.check_key == check_key(chk["slug"]),
                   ih.c.status != "REMOVED"))
    if connector_ids is not None:
        stmt = stmt.where(ih.c.connector_id.in_(connector_ids or [""]))
    out = []
    for r in conn.execute(stmt.order_by(ih.c.hostname, ih.c.external_id)).mappings():
        if fleet_packs.platform_family(r["platform"]) in chk["platforms"]:
            out.append(dict(r))
    return out


# ── writes ──────────────────────────────────────────────────────────────────────────────

def _version(conn, tenant_id: str, check_id: str, checked: osquery_guard.Checked, platforms: list[str],
             template_key: str | None, template_params: dict | None, user_id: str | None, now: str) -> None:
    conn.execute(insert(t("custom_host_check_versions")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, check_id=check_id, query=checked.query,
        query_sha256=checked.sha256, platforms=platforms, template_key=template_key,
        template_params=template_params if template_key else None, changed_by_user_id=user_id,
        created_at=now))


def set_controls(conn, tenant_id: str, test_id: str, control_ids: list[str]) -> None:
    ctc, c = t("control_test_controls"), t("controls")
    wanted = sorted(set(control_ids or []))
    if wanted:
        found = set(conn.execute(select(c.c.id).where(c.c.tenant_id == tenant_id,
                                                      c.c.id.in_(wanted))).scalars())
        if found != set(wanted):
            raise CustomCheckError("one or more controls were not found")
    conn.execute(delete(ctc).where(ctc.c.tenant_id == tenant_id, ctc.c.test_id == test_id,
                                   ctc.c.control_id.notin_(wanted or [""])))
    for cid in wanted:
        conn.execute(pg_insert(ctc).values(tenant_id=tenant_id, test_id=test_id, control_id=cid)
                     .on_conflict_do_nothing())


def _check_owner(conn, tenant_id: str, person_id: str | None) -> None:
    if person_id and conn.execute(select(t("people").c.id).where(
            t("people").c.id == person_id, t("people").c.tenant_id == tenant_id)).first() is None:
        raise CustomCheckError("owner not found")


def _free_slug(conn, tenant_id: str, base: str) -> str:
    chc, ct = t("custom_host_checks"), t("control_tests")
    taken = set(conn.execute(select(chc.c.slug).where(chc.c.tenant_id == tenant_id)).scalars()) | {
        k[len(TEST_KEY_PREFIX):] for k in conn.execute(select(ct.c.test_key).where(
            ct.c.tenant_id == tenant_id, ct.c.test_key.like(TEST_KEY_PREFIX + "%"))).scalars()}
    if base not in taken:
        return base
    for i in range(2, 1000):
        cand = f"{base[:44]}_{i}"
        if cand not in taken:
            return cand
    raise CustomCheckError("could not find a free identifier for this check", 409)


def create(conn, tenant_id: str, user_id: str | None, data: dict, now: str | None = None) -> dict:
    """`data`: name, description, resolution, platforms, severity, query (already guarded:
    an osquery_guard.Checked), template_key, template_params, enabled, slug (optional),
    control_ids, owner_person_id, interval_minutes, auto_create_finding, finding_due_days."""
    now = now or now_iso()
    checked: osquery_guard.Checked = data["checked"]
    platforms = clean_platforms(data["platforms"])
    _check_owner(conn, tenant_id, data.get("owner_person_id"))
    if data.get("slug"):
        slug = data["slug"]
        if not SLUG_RE.match(slug):
            raise CustomCheckError("the identifier must be 3 to 48 lowercase letters, digits or _")
        if _free_slug(conn, tenant_id, slug) != slug:
            raise CustomCheckError(f"a custom check {slug} already exists", 409)
    else:
        slug = _free_slug(conn, tenant_id, slugify(data["name"]))
    ct, chc = t("control_tests"), t("custom_host_checks")
    test_id, check_id = str(uuid.uuid4()), str(uuid.uuid4())
    enabled = bool(data.get("enabled", True))
    conn.execute(insert(ct).values(
        id=test_id, tenant_id=tenant_id, test_key=test_key(slug), name=data["name"],
        description=data.get("description"), source_type="fleet", enabled=enabled,
        interval_minutes=data.get("interval_minutes") or DEFAULT_INTERVAL_MINUTES,
        owner_person_id=data.get("owner_person_id") or None,
        auto_create_finding=data.get("auto_create_finding", True),
        finding_due_days=data.get("finding_due_days") or 30,
        next_run_at=now, created_at=now, updated_at=now))
    conn.execute(insert(chc).values(
        id=check_id, tenant_id=tenant_id, slug=slug, name=data["name"],
        description=data.get("description"), resolution=data.get("resolution"),
        platforms=platforms, severity=data.get("severity") or "MEDIUM", query=checked.query,
        template_key=data.get("template_key"), template_params=data.get("template_params") or {},
        enabled=enabled, control_test_id=test_id, created_by_user_id=user_id,
        updated_by_user_id=user_id, created_at=now, updated_at=now))
    _version(conn, tenant_id, check_id, checked, platforms, data.get("template_key"),
             data.get("template_params"), user_id, now)
    set_controls(conn, tenant_id, test_id, data.get("control_ids") or [])
    return get(conn, tenant_id, check_id)


#: Fields whose change Fleet must hear about.
_FLEET_FIELDS = ("query", "platforms", "description", "resolution", "enabled")


def update(conn, tenant_id: str, chk: dict, user_id: str | None, changes: dict,
           now: str | None = None) -> tuple[dict, list[str], bool]:
    """Apply `changes` (the custom row's fields plus control-test settings and control_ids;
    `checked` for a new query). Returns (row, changed field names, query_changed)."""
    if chk["deleted_at"]:
        raise CustomCheckError("this custom check was deleted", 409)
    now = now or now_iso()
    chc, ct = t("custom_host_checks"), t("control_tests")
    vals: dict = {}
    test_vals: dict = {}
    if "checked" in changes:
        if changes["checked"].query != chk["query"]:
            vals["query"] = changes["checked"].query
        for k in ("template_key", "template_params"):
            if k in changes and changes[k] != chk[k]:
                vals[k] = changes[k] if k == "template_key" else (changes[k] or {})
    if "platforms" in changes:
        p = clean_platforms(changes["platforms"])
        if p != sorted(chk["platforms"]):
            vals["platforms"] = p
    for k in ("name", "description", "resolution", "severity", "enabled"):
        if k in changes and changes[k] != chk[k]:
            vals[k] = changes[k]
    for k in ("interval_minutes", "auto_create_finding", "finding_due_days"):
        if k in changes and changes[k] is not None and changes[k] != chk.get(k):
            test_vals[k] = changes[k]
    if "owner_person_id" in changes:
        _check_owner(conn, tenant_id, changes["owner_person_id"])
        if (changes["owner_person_id"] or None) != chk["owner_person_id"]:
            test_vals["owner_person_id"] = changes["owner_person_id"] or None
    for k in ("name", "description", "enabled"):
        if k in vals:
            test_vals[k] = vals[k]
    if vals.get("enabled") is True:
        test_vals["next_run_at"] = now          # a re-enabled test runs on the next tick
    query_changed = "query" in vals or "platforms" in vals
    if any(k in vals for k in _FLEET_FIELDS):
        vals.update(fleet_synced_at=None, fleet_sync_error=None)
    if vals:
        vals["updated_by_user_id"] = user_id
        conn.execute(update_stmt(chc, chk, tenant_id).values(**vals))
    if test_vals:
        conn.execute(sa_update(ct).where(ct.c.id == chk["control_test_id"], ct.c.tenant_id == tenant_id)
                     .values(**test_vals))
    if query_changed:
        checked = changes.get("checked") or osquery_guard.check(chk["query"])
        _version(conn, tenant_id, chk["id"], checked, vals.get("platforms", chk["platforms"]),
                 vals.get("template_key", chk["template_key"]),
                 vals.get("template_params", chk["template_params"]), user_id, now)
    changed = sorted((set(vals) | set(test_vals)) - {"updated_by_user_id", "fleet_synced_at",
                                                     "fleet_sync_error", "next_run_at"})
    if "control_ids" in changes:
        before = set(conn.execute(select(t("control_test_controls").c.control_id).where(
            t("control_test_controls").c.tenant_id == tenant_id,
            t("control_test_controls").c.test_id == chk["control_test_id"])).scalars())
        set_controls(conn, tenant_id, chk["control_test_id"], changes["control_ids"] or [])
        if before != set(changes["control_ids"] or []):
            changed.append("control_ids")
    # Results of the old SQL (or of a check that no longer runs) are not results of this check.
    if query_changed or vals.get("enabled") is False:
        prune_results(conn, tenant_id, [check_key(chk["slug"])])
    return get(conn, tenant_id, chk["id"]), sorted(changed), query_changed


def update_stmt(chc, chk: dict, tenant_id: str):
    return sa_update(chc).where(chc.c.id == chk["id"], chc.c.tenant_id == tenant_id)


def soft_delete(conn, tenant_id: str, chk: dict, user_id: str | None, now: str | None = None) -> dict:
    if chk["deleted_at"]:
        raise CustomCheckError("this custom check was already deleted", 409)
    now = now or now_iso()
    chc, ct = t("custom_host_checks"), t("control_tests")
    conn.execute(update_stmt(chc, chk, tenant_id).values(
        enabled=False, deleted_at=now, deleted_by_user_id=user_id, updated_by_user_id=user_id,
        fleet_synced_at=None, fleet_sync_error=None))
    conn.execute(sa_update(ct).where(ct.c.id == chk["control_test_id"], ct.c.tenant_id == tenant_id)
                 .values(enabled=False))
    prune_results(conn, tenant_id, [check_key(chk["slug"])])
    return get(conn, tenant_id, chk["id"])


def prune_results(conn, tenant_id: str, keys: list[str]) -> int:
    if not keys:
        return 0
    hc = t("host_check_results")
    res = conn.execute(delete(hc).where(hc.c.tenant_id == tenant_id, hc.c.check_key.in_(keys)))
    return res.rowcount or 0


def prune_orphans(conn, tenant_id: str) -> int:
    """Host results of custom checks that are disabled, deleted or gone: today nothing else
    ever deletes a host_check_results row, so a stale PASS / FAIL would linger forever."""
    chc, hc = t("custom_host_checks"), t("host_check_results")
    live = [check_key(s) for s in conn.execute(select(chc.c.slug).where(
        chc.c.tenant_id == tenant_id, chc.c.enabled.is_(True), chc.c.deleted_at.is_(None))).scalars()]
    stmt = delete(hc).where(hc.c.tenant_id == tenant_id, hc.c.check_key.like(CHECK_KEY_PREFIX + "%"))
    if live:
        stmt = stmt.where(hc.c.check_key.notin_(live))
    return conn.execute(stmt).rowcount or 0


# ── Fleet push state ────────────────────────────────────────────────────────────────────

def for_sync(tenant_id: str) -> list[dict]:
    """Every check of the organisation, with `active` (should exist in Fleet). Its own short
    transaction: the caller then talks to Fleet with no transaction open."""
    with tenant_scope(tenant_id), engine.begin() as conn:
        rows = list_checks(conn, tenant_id, include_deleted=True)
    for r in rows:
        r["active"] = bool(r["enabled"] and not r["deleted_at"])
    return rows


def record_sync(tenant_id: str, checks: list[dict], outcome: dict | None, error: str | None = None) -> None:
    """Store what a push achieved. A check edited while the push was in flight keeps
    fleet_synced_at NULL (still pending), so the next sync pushes the newer version."""
    now = now_iso()
    chc = t("custom_host_checks")
    with tenant_scope(tenant_id), engine.begin() as conn:
        for c in checks:
            cond = [chc.c.id == c["id"], chc.c.tenant_id == tenant_id]
            same = cond + [chc.c.updated_at == c["updated_at"]]
            if outcome is None:
                if c["active"]:
                    conn.execute(sa_update(chc).where(*same).values(fleet_sync_error=(error or "push failed")[:1000]))
                continue
            if c["active"]:
                err = outcome["errors"].get(c["id"])
                pid = outcome["policies"].get(c["id"])
                if err:
                    conn.execute(sa_update(chc).where(*same).values(fleet_sync_error=err[:1000]))
                elif pid is not None:
                    res = conn.execute(sa_update(chc).where(*same).values(
                        fleet_policy_id=int(pid), fleet_synced_at=now, fleet_sync_error=None))
                    if not res.rowcount:
                        conn.execute(sa_update(chc).where(*cond).values(fleet_policy_id=int(pid)))
            elif c["fleet_policy_id"] is not None and not outcome.get("delete_failed"):
                conn.execute(sa_update(chc).where(*same).values(fleet_policy_id=None, fleet_synced_at=now))
        prune_orphans(conn, tenant_id)


def bundled_row(conn, tenant_id: str) -> dict | None:
    c = t("connectors")
    r = conn.execute(select(c).where(c.c.tenant_id == tenant_id, c.c.connector_type == "fleet",
                                     c.c.mode == "BUNDLED", c.c.status.in_(("ACTIVE", "ERROR")))
                     ).mappings().first()
    return dict(r) if r else None


def push_now(tenant_id: str) -> dict:
    """Reconcile this organisation's custom checks with the bundled Fleet now, instead of at the
    next 15-minute sync. Raises CustomCheckError (409 no bundled Fleet, 502 Fleet refused)."""
    from api.integrations import crypto
    from api.integrations import engine as sync_engine
    from api.integrations.base import ConnectorError
    from api.integrations.connectors import fleet
    with tenant_scope(tenant_id), engine.begin() as conn:
        row = bundled_row(conn, tenant_id)
    if row is None:
        raise CustomCheckError("custom checks are pushed to the bundled Fleet, and this organisation "
                               "has no active bundled Fleet (Security → Servers)", 409)
    checks = for_sync(tenant_id)
    try:
        creds = crypto.decrypt(row["tenant_id"], row["id"], row["credentials_ciphertext"],
                               row["credentials_key_id"]) if row.get("credentials_ciphertext") else {}
        http = sync_engine.make_http(row)
        try:
            fleet.authenticate(http, (creds.get("api_token") or "").strip())
            outcome = fleet.apply_custom_checks(http, checks)
        finally:
            http.close()
    except (ConnectorError, crypto.CryptoError) as e:
        msg = getattr(e, "message", None) or str(e)
        logger.warning(f"custom checks: push to the bundled Fleet failed for tenant {tenant_id}: {msg}")
        record_sync(tenant_id, checks, None, f"the push to Fleet failed: {msg}")
        raise CustomCheckError(f"the bundled Fleet refused the push: {msg}", 502) from None
    record_sync(tenant_id, checks, outcome)
    return outcome
