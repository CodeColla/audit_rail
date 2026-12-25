"""#66 — risk approval state and change history, shared by the register routes
(api/routers/registers.py) and the governance routes (api/routers/risk_assessment.py).

Approval states: DRAFT → SUBMITTED → APPROVED | ACCEPTED, or back to DRAFT when returned.
A material edit to an APPROVED/ACCEPTED risk sends it back to DRAFT (a RESET event): the
sign-off was given to the old scores and treatment, not the new ones.
"""

from __future__ import annotations

import uuid

from sqlalchemy import insert, select, update

from api.core.database import t
from api.core.util import now_iso

APPROVAL_STATUSES = ("DRAFT", "SUBMITTED", "APPROVED", "ACCEPTED")
DECIDED = ("APPROVED", "ACCEPTED")
MATERIAL_FIELDS = ("inherent_likelihood", "inherent_impact", "residual_likelihood",
                   "residual_impact", "treatment", "status")

#: Columns a change diff never reports: bookkeeping, or derived from columns that are reported.
_NOT_DIFFED = {"updated_at", "inherent_score", "residual_score"}


def diff(old: dict, new_vals: dict) -> dict:
    """{field: [old, new]} for each supplied field whose value actually changes."""
    return {k: [old.get(k), v] for k, v in new_vals.items()
            if k not in _NOT_DIFFED and old.get(k) != v}


def is_material(changes: dict) -> bool:
    return any(k in changes for k in MATERIAL_FIELDS)


def record_event(conn, *, tenant_id: str, risk_id: str, action: str, from_status: str | None,
                 to_status: str | None, actor_user_id: str, comment: str | None = None) -> None:
    conn.execute(insert(t("risk_approval_events")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, risk_id=risk_id, action=action,
        from_status=from_status, to_status=to_status, actor_user_id=actor_user_id,
        comment=comment, created_at=now_iso()))


def reset_if_material(conn, *, tenant_id: str, risk: dict, changes: dict,
                      actor_user_id: str | None) -> bool:
    """Send a decided risk back to DRAFT when a material field changed. True if it did."""
    if risk.get("approval_status") not in DECIDED or not is_material(changes):
        return False
    rk = t("risks")
    conn.execute(update(rk).where(rk.c.id == risk["id"], rk.c.tenant_id == tenant_id).values(
        approval_status="DRAFT", approved_at=None, approved_by_user_id=None,
        approval_comment=None, updated_at=now_iso()))
    if actor_user_id:
        record_event(conn, tenant_id=tenant_id, risk_id=risk["id"], action="RESET",
                     from_status=risk["approval_status"], to_status="DRAFT",
                     actor_user_id=actor_user_id,
                     comment="Material change: " + ", ".join(
                         sorted(k for k in changes if k in MATERIAL_FIELDS)))
    return True


def is_super_admin(conn, tenant_id: str, user_id: str | None) -> bool:
    """The organisation's owner (`tenants.super_admin_user_id`), the one caller exempt from the
    no-self-approval rule — the same test api/core/permissions.py uses for its bypass."""
    if not user_id:
        return False
    tn = t("tenants")
    return conn.execute(select(tn.c.id).where(
        tn.c.id == tenant_id, tn.c.super_admin_user_id == user_id)).first() is not None
