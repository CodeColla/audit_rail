"""#36: run every connector that is due. Sequential, one tenant scope at a time (see
api/integrations/engine.run_due): the scheduler runs inside the API process, so syncs must not
fan out into threads competing with requests for the connection pool."""

from __future__ import annotations

from api.core.config import settings
from api.core.logging import logger
from api.integrations import engine


def run_due_syncs() -> dict:
    out = engine.run_due()
    if out.get("synced") or out.get("recovered"):
        logger.info(f"integrations: {out['synced']} sync(s) run, "
                    f"{out['recovered']} interrupted lease(s) released")
    return out


JOBS = [
    (run_due_syncs, {"trigger": "interval", "seconds": settings.integrations_sync_poll_seconds,
                     "max_instances": 1, "coalesce": True}),
]
