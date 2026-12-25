"""Background jobs, one module per feature (1.4.0).

`register_all(scheduler)` imports every `api/jobs/*.py` module and adds each
`(func, trigger_kwargs)` pair in its `JOBS` list to the scheduler (#67 compliance calendar,
#36 integrations sync). A new scheduled job is a new file; nothing shared has to change, so
parallel branches never edit the same lines. Each job gets the id `<module>.<function>`
unless its kwargs set one, with `replace_existing=True`, and a module that fails to import is
logged and skipped so one broken job does not stop the others.

Per-tenant maintenance jobs (#68 certificate expiry, #66 risk reviews) define no `JOBS`;
they expose a function that `api.domain.tasks_engine.run_maintenance` calls inside the
tenant's own `tenant_scope` and transaction.

Every scheduled job walks the tenants itself and runs each one inside `tenant_scope(tid)`,
the same way `tasks_engine.run_maintenance` does: the scheduler has no caller tenant and
there is no RLS bypass role.
"""

from __future__ import annotations

import importlib
import pkgutil

from api.core.logging import logger


def register_all(scheduler) -> int:
    added = 0
    for mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if mod.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"{__name__}.{mod.name}")
        except Exception as e:  # noqa: BLE001 — one broken job must not stop the others
            logger.error(f"scheduler job module {mod.name} failed to import: {e}")
            continue
        for func, trigger_kwargs in getattr(module, "JOBS", ()):
            kwargs = {"id": f"{mod.name}.{func.__name__}", "replace_existing": True,
                      **trigger_kwargs}
            scheduler.add_job(func, **kwargs)
            added += 1
            logger.info(f"scheduled job {kwargs['id']} ({trigger_kwargs})")
    return added
