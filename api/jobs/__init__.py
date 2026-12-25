"""Background jobs, one module per feature (1.4.0).

`register_all(scheduler)` imports every `api/jobs/*.py` module and adds each
`(func, trigger_kwargs)` pair in its `JOBS` list to the scheduler. A new job is a new file;
nothing shared has to change, so parallel branches never edit the same lines.

Every job walks the tenants itself and runs each one inside `tenant_scope(tid)`, the same way
`tasks_engine.run_maintenance` does: the scheduler has no caller tenant and there is no RLS
bypass role.
"""

from __future__ import annotations

import importlib
import pkgutil

from api.core.logging import logger


def register_all(scheduler) -> int:
    added = 0
    for mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        module = importlib.import_module(f"{__name__}.{mod.name}")
        for func, trigger_kwargs in getattr(module, "JOBS", ()):
            scheduler.add_job(func, id=f"{mod.name}.{func.__name__}", replace_existing=True,
                              **trigger_kwargs)
            added += 1
            logger.info(f"scheduled job {mod.name}.{func.__name__} ({trigger_kwargs})")
    return added
