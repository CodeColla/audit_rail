"""Server vs Workstation (#97): what a host is, as a connector guesses it and as a person says.

Two columns on `integration_hosts`, because every sync rewrites the first:

  host_kind           the connector's guess (`detect()` for Fleet), refreshed on each sync
  host_kind_override  a person's tag from Security → Servers; NULL = trust the guess

The effective kind is `coalesce(host_kind_override, host_kind)`: `effective()` in Python,
`effective_col()` in SQL. The Servers list, its filter, the summary, the exports, the drawer and
the asset created from a host all read the effective kind, so a tag set once survives every sync.
"""

from __future__ import annotations

from sqlalchemy import func

from api.domain import fleet_packs
from api.integrations.base import HOST_KINDS

KINDS = HOST_KINDS
LABELS = {"SERVER": "Server", "WORKSTATION": "Workstation", "NETWORK_DEVICE": "Network device",
          "CONTAINER_HOST": "Container host", "OTHER": "Other"}

#: The seeded `asset_subtype` vocabulary value an asset created from a host gets.
ASSET_SUBTYPE = {"SERVER": "Server", "CONTAINER_HOST": "Server", "WORKSTATION": "Workstation",
                 "NETWORK_DEVICE": "Network device", "OTHER": None}

#: osquery `chassis_info.type` / SMBIOS chassis words that mean a person's machine.
_PERSONAL_CHASSIS = ("laptop", "notebook", "portable", "desktop", "all in one", "convertible",
                     "detachable", "tablet", "hand held")


def detect(platform: str | None, os_version: str | None, chassis: str | None = None) -> str:
    """The kind a Fleet / osquery host most likely is, from what Fleet reports about it.

      macOS                                     → WORKSTATION
      Windows with "Server" in its OS version   → SERVER, any other Windows → WORKSTATION
      Linux (and anything unrecognised)         → SERVER, unless a laptop/desktop chassis is known

    A misclassified Linux desktop is expected now and then; the override is the answer."""
    family = fleet_packs.platform_family(platform)
    if family == "darwin":
        return "WORKSTATION"
    if family == "windows":
        return "SERVER" if "server" in (os_version or "").lower() else "WORKSTATION"
    c = (chassis or "").lower()
    if c and any(word in c for word in _PERSONAL_CHASSIS):
        return "WORKSTATION"
    return "SERVER"


def effective(row: dict) -> str:
    return row.get("host_kind_override") or row.get("host_kind") or "OTHER"


def effective_col(ih):
    """`coalesce(host_kind_override, host_kind)` on an `integration_hosts` table object."""
    return func.coalesce(ih.c.host_kind_override, ih.c.host_kind)


__all__ = ["ASSET_SUBTYPE", "KINDS", "LABELS", "detect", "effective", "effective_col"]
