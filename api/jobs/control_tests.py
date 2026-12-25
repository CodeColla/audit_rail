"""#37 — run due automated control tests, every 15 minutes, one organisation at a time.

Each tenant runs in its own `tenant_scope` (engine.run_due_for), and each test in its own
transaction, so a broken evaluator or one organisation's bad data never stops the rest. A test
is due when its `next_run_at` has passed (its own interval, default daily); the 15-minute tick
only bounds how late a due test can start.
"""

from __future__ import annotations

from sqlalchemy import select

from api.control_tests.engine import run_due_for
from api.core.database import engine, t
from api.core.logging import logger


def run_due_tests() -> dict:
    out = {"tenants": 0, "ran": 0, "drift": 0, "alerts": 0}
    try:
        with engine.connect() as conn:
            tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    except Exception as e:  # noqa: BLE001 — the scheduler must keep running
        logger.error(f"control tests: could not list tenants: {e!r}")
        return out
    for tid in tenant_ids:
        res = run_due_for(tid)
        out["tenants"] += 1
        for k in ("ran", "drift", "alerts"):
            out[k] += res[k]
    return out


JOBS = [
    (run_due_tests, {"trigger": "interval", "minutes": 15, "max_instances": 1, "coalesce": True}),
]
