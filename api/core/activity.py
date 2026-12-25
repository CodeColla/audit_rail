"""Append-only activity log — every mutation should call log().

A compliance product must survive its own audit (see docs/phase1 NFRs), so this
is write-only and best-effort: a logging failure must never break the request.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid

from sqlalchemy import insert

from api.core.database import engine, t, tenant_scope
from api.core.logging import logger


def log(
    *,
    tenant_id: str,
    actor_user_id: str | None,
    action: str,
    entity_type: str | None = None,
    entity_id: str | None = None,
    detail: dict | None = None,
    actor_kind: str | None = None,
    actor_ip: str | None = None,
    actor_label: str | None = None,
) -> None:
    """`actor_kind`/`actor_ip`/`actor_label` are for callers that are not a member, e.g. a
    public download by token (#56: 'external'). Omitted, the column default applies."""
    extra = {k: v for k, v in (("actor_kind", actor_kind), ("actor_ip", actor_ip),
                               ("actor_label", actor_label)) if v is not None}
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        # Its own connection, so it binds its own tenant: the row must belong to tenant_id even
        # when the request is acting for another one.
        with tenant_scope(tenant_id), engine.begin() as conn:
            conn.execute(insert(t("activity_log")).values(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                actor_user_id=actor_user_id,
                action=action,
                entity_type=entity_type,
                entity_id=entity_id,
                detail=json.dumps(detail) if detail else None,
                created_at=now,
                **extra,
            ))
    except Exception as e:  # logging must not break the caller, but must not go silent either
        logger.error(f"activity.log failed for {action} (tenant {tenant_id}): {e}")
