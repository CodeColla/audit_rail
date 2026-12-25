"""Scheduler jobs, one module per feature (1.4.0).

Each `api/jobs/<name>.py` exposes `JOBS = [(func, add_job_kwargs), ...]`; `register_all`
discovers them, so a new job is a new file and never a shared line in api/main.py.
"""

from __future__ import annotations

import importlib
import pkgutil

from api.core.logging import logger


def register_all(scheduler) -> list[str]:
    names = []
    for mod in pkgutil.iter_modules(__path__):
        if mod.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"{__name__}.{mod.name}")
        except Exception as e:  # noqa: BLE001 — one broken job must not stop the others
            logger.error(f"scheduler job module {mod.name} failed to import: {e}")
            continue
        for func, kwargs in getattr(module, "JOBS", []):
            scheduler.add_job(func, **kwargs)
            names.append(f"{mod.name}.{func.__name__}")
    return names
