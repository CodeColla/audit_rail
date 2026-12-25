"""Connector types, discovered from `api/integrations/connectors/*.py` (#36).

Each module there exports `TYPE` (a `ConnectorType`) and `Connector` (a `BaseConnector`
subclass). Adding a connector is adding a file: nothing in this module, the engine, the router
or the UI's generic Connect form changes. Modules whose name starts with `_e2e_` load only when
`E2E_TEST_HOOKS=1`; any other leading underscore means "not a connector".
"""

from __future__ import annotations

import importlib
import os
import pkgutil
from dataclasses import asdict, dataclass, field
from typing import Callable

from api.core.logging import logger

CATEGORIES = ("SAAS_IDP", "BUNDLED_TOOL", "BYO_TOOL")
FIELD_TYPES = ("text", "password", "textarea", "select", "number", "checkbox", "url")


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    type: str = "text"
    required: bool = False
    secret: bool = False
    help: str | None = None
    placeholder: str | None = None
    options: tuple[tuple[str, str], ...] = ()     # (value, label) for type="select"
    default: str | int | bool | None = None
    # Show this field only when another field has one of these values, e.g. the GitHub App
    # fields only for auth_method=app. Purely presentational; `validate` enforces the rule.
    show_when: tuple[str, tuple[str, ...]] | None = None


@dataclass(frozen=True)
class EvidenceKey:
    key: str
    title: str
    description: str = ""
    evidence_type: str = "Report"
    suggested_control_codes: tuple[str, ...] = ()
    # Longer than the vault's 60-day "expiring" window (util.evidence_status), so evidence a
    # running sync keeps re-confirming reads "valid", turns "expiring" about a month after
    # syncs stop, and "expired" (stale in readiness) at this many days.
    freshness_days: int = 90


@dataclass(frozen=True)
class ConnectorType:
    key: str
    display_name: str
    category: str
    description: str
    modes: tuple[str, ...] = ("EXTERNAL",)
    default_base_url: str | None = None
    base_url_required: bool = False
    # A setting that must be non-empty for the type to be offered (e.g. FLEET_INTERNAL_URL
    # for the bundled Fleet). Read from settings first, then the environment.
    requires_setting: str | None = None
    credential_fields: tuple[Field, ...] = ()
    config_fields: tuple[Field, ...] = ()
    evidence_keys: tuple[EvidenceKey, ...] = ()
    object_types: tuple[str, ...] = ()
    emits_hosts: bool = False
    min_interval_minutes: int = 60
    default_interval_minutes: int = 1440
    setup_steps: tuple[str, ...] = ()
    docs_path: str | None = None
    # Extra per-tenant gate, e.g. a bundled tool bound to one organisation.
    is_available: Callable[[str], bool] | None = field(default=None, compare=False)
    # [#56] A type offering both modes can gate BUNDLED alone (the bundled Fleet exists only
    # with the agent profile, for one organisation) while EXTERNAL stays open to everyone.
    bundled_available: Callable[[str], bool] | None = field(default=None, compare=False)
    # [#56] Set when a BUNDLED connection is created by a dedicated pairing endpoint (it
    # generates the credentials), so the generic Connect form must not create one.
    bundled_setup_path: str | None = None

    def evidence_key(self, key: str) -> EvidenceKey | None:
        return next((e for e in self.evidence_keys if e.key == key), None)

    @property
    def secret_field_names(self) -> list[str]:
        return [f.name for f in self.credential_fields if f.secret]

    def public(self) -> dict:
        d = asdict(self)
        d.pop("is_available", None)
        d.pop("bundled_available", None)
        for group in ("credential_fields", "config_fields"):
            for f in d[group]:
                f["options"] = [{"value": v, "label": lbl} for v, lbl in f["options"]]
                if f["show_when"]:
                    f["show_when"] = {"field": f["show_when"][0], "values": list(f["show_when"][1])}
        return d


_TYPES: dict[str, ConnectorType] = {}
_CLASSES: dict[str, type] = {}
_loaded = False


def register(ctype: ConnectorType, cls: type) -> None:
    if ctype.category not in CATEGORIES:
        raise ValueError(f"{ctype.key}: unknown category {ctype.category}")
    _TYPES[ctype.key] = ctype
    _CLASSES[ctype.key] = cls


def unregister(key: str) -> None:
    _TYPES.pop(key, None)
    _CLASSES.pop(key, None)


def _e2e_enabled() -> bool:
    return os.environ.get("E2E_TEST_HOOKS") == "1"


def load(*, include_e2e: bool | None = None) -> None:
    """Import every connector module. A broken connector is logged and skipped: one bad file
    must not take the Integrations tab (or the API) down with it."""
    global _loaded
    from api.integrations import connectors as pkg
    include_e2e = _e2e_enabled() if include_e2e is None else include_e2e
    for mod in pkgutil.iter_modules(pkg.__path__):
        name = mod.name
        if name.startswith("_e2e_"):
            if not include_e2e:
                continue
        elif name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"{pkg.__name__}.{name}")
            register(module.TYPE, module.Connector)
        except Exception as e:  # noqa: BLE001
            logger.error(f"connector module {name} failed to load: {e}")
    _loaded = True


def _ensure() -> None:
    if not _loaded:
        load()


def all_types() -> list[ConnectorType]:
    _ensure()
    return sorted(_TYPES.values(), key=lambda c: (CATEGORIES.index(c.category), c.display_name))


def get_type(key: str) -> ConnectorType | None:
    _ensure()
    return _TYPES.get(key)


def connector_class(key: str) -> type | None:
    _ensure()
    return _CLASSES.get(key)


def _setting_present(name: str) -> bool:
    from api.core.config import settings
    value = getattr(settings, name.lower(), None)
    if value in (None, ""):
        value = os.environ.get(name.upper())
    return bool(value)


def is_offered(ctype: ConnectorType, tenant_id: str) -> bool:
    if ctype.requires_setting and not _setting_present(ctype.requires_setting):
        return False
    if ctype.is_available is not None:
        try:
            return bool(ctype.is_available(tenant_id))
        except Exception as e:  # noqa: BLE001
            logger.error(f"connector type {ctype.key} availability check failed: {e}")
            return False
    return True


def bundled_offered(ctype: ConnectorType, tenant_id: str) -> bool:
    """Whether this tenant may have a BUNDLED connection of the type (#56)."""
    if "BUNDLED" not in ctype.modes or not is_offered(ctype, tenant_id):
        return False
    if ctype.bundled_available is None:
        return True
    try:
        return bool(ctype.bundled_available(tenant_id))
    except Exception as e:  # noqa: BLE001
        logger.error(f"connector type {ctype.key} bundled availability check failed: {e}")
        return False
