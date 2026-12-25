"""The control-test catalogue, discovered from `api/control_tests/catalog/*.py` (#37).

Each module exports `TESTS: tuple[TestDef, ...]`. Adding a test is adding to a file here:
nothing in the engine, the router or the UI changes, and `ensure_catalog()` gives every
organisation its row the next time the job or the Control tests screen runs. A module that
fails to import is logged and skipped, so one broken pack cannot hide the others.
"""

from __future__ import annotations

import importlib
import pkgutil

from api.control_tests.base import TestDef
from api.core.logging import logger

_TESTS: dict[str, TestDef] = {}
_loaded = False


def _load() -> None:
    global _loaded
    for mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if mod.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"{__name__}.{mod.name}")
        except Exception as e:  # noqa: BLE001 — one broken pack must not hide the others
            logger.error(f"control-test pack {mod.name} failed to import: {e}")
            continue
        for test in getattr(module, "TESTS", ()):
            if test.key in _TESTS:
                logger.error(f"control test {test.key} is defined twice; keeping the first")
                continue
            _TESTS[test.key] = test
    _loaded = True


def all_tests() -> list[TestDef]:
    if not _loaded:
        _load()
    return sorted(_TESTS.values(), key=lambda d: d.key)


def get(key: str) -> TestDef | None:
    if not _loaded:
        _load()
    return _TESTS.get(key)
