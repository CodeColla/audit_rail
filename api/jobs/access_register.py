"""#85 — daily: access that is past its expiry date and still ACTIVE in the register.

One bell per application owner (business and technical owner; the Super Admin when neither has a
login, because notifications.user_id is NOT NULL and an alert nobody sees is worthless), naming
the application and how many accounts expired. In-app only: no email and no webhook, because SMTP
is off on the appliance and the bell is the signal (the plan, 1.6.0 section 2.5).

Each grant rings once per expiry date: the mark is an EXPIRY_NOTIFIED row in the grant's own
append-only history (field_changes.expires_at), so no extra table is needed. Moving the expiry
date (an extension) re-arms it. Each tenant runs in its own `tenant_scope` (api/jobs/__init__.py).
"""

from __future__ import annotations

from sqlalchemy import select

from api.core import activity
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import today_iso
from api.domain import access_register as reg
from api.domain import vendor_assessments as va


def run_for_tenant(conn, tenant_id: str, today: str | None = None) -> dict:
    day = (today or today_iso())[:10]
    g, a, ev = t("application_access_grants"), t("applications"), t("application_access_events")
    expired = conn.execute(select(g.c.id, g.c.application_id, g.c.expires_at).where(
        g.c.tenant_id == tenant_id, g.c.status == "ACTIVE", g.c.expires_at.isnot(None),
        # Text comparison: any expiry ON `day` (date or timestamp) sorts after "YYYY-MM-DD", so
        # only the days already over count.
        g.c.expires_at < day)).mappings().all()
    if not expired:
        return {"grants": 0, "notified": 0}
    marked = {(r["grant_id"], (r["field_changes"] or {}).get("expires_at")) for r in conn.execute(
        select(ev.c.grant_id, ev.c.field_changes).where(
            ev.c.tenant_id == tenant_id, ev.c.kind == "EXPIRY_NOTIFIED",
            ev.c.grant_id.in_([r["id"] for r in expired]))).mappings()}
    fresh = [r for r in expired if (r["id"], r["expires_at"]) not in marked]
    if not fresh:
        return {"grants": 0, "notified": 0}
    by_app: dict[str, list[dict]] = {}
    for r in fresh:
        by_app.setdefault(r["application_id"], []).append(r)
    apps = {r["id"]: dict(r) for r in conn.execute(select(
        a.c.id, a.c.name, a.c.business_owner_person_id, a.c.technical_owner_person_id).where(
        a.c.tenant_id == tenant_id, a.c.id.in_(list(by_app)))).mappings()}
    notified = 0
    for app_id, rows in by_app.items():
        app = apps[app_id]
        for r in rows:
            reg.write_event(conn, tenant_id, r["id"], "EXPIRY_NOTIFIED",
                            field_changes={"expires_at": r["expires_at"]},
                            reason="Past its expiry date and still active")
        owners = [app["business_owner_person_id"], app["technical_owner_person_id"]]
        users = [va.recipient(conn, tenant_id, pid)[0] for pid in dict.fromkeys(owners) if pid] \
            or [va.recipient(conn, tenant_id, None)[0]]
        n = len(rows)
        notified += va.notify(
            conn, tenant_id, users, type_="access_grant_expired",
            title=f"{n} expired access record{'s' if n != 1 else ''} still active: {app['name']}",
            body=(f"{n} account{'s' if n != 1 else ''} on {app['name']} "
                  f"{'are' if n != 1 else 'is'} past {'their' if n != 1 else 'its'} expiry date but "
                  "still active in the access register. Remove the access and revoke the record, or "
                  "extend its expiry date."),
            entity_type="application", entity_id=app_id)
    return {"grants": len(fresh), "notified": notified}


def run_daily(today: str | None = None) -> None:
    """Scheduler entry point: every tenant, each in its own scope."""
    with engine.connect() as conn:
        tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    for tid in tenant_ids:
        try:
            with tenant_scope(tid), engine.begin() as conn:
                result = run_for_tenant(conn, tid, today)
        except Exception as e:  # noqa: BLE001 — one tenant's failure must not stop the others
            logger.error(f"access register expiry job failed for tenant {tid}: {e!r}")
            continue
        if any(result.values()):
            activity.log(tenant_id=tid, actor_user_id=None, action="access_register.expiry_run",
                         entity_type="application", detail=result)


JOBS = [(run_daily, {"trigger": "cron", "hour": 6, "minute": 30,
                     "max_instances": 1, "coalesce": True})]

