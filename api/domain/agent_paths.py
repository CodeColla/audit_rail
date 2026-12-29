"""The Fleet agent paths AuditRail lets through, shared by both transports (#96, #97).

  • 443: the agent relay inside this API (api/routers/agent_relay.py).
  • 8443: the dedicated gateway (_docker/agent/gateway.nginx.conf).

Both must say yes to exactly the same requests. tests/test_96_agent_relay.py parses the nginx
config and compares it with `decide()` on one table of paths, so a change here without the same
change there (or the reverse) fails the suite.

Fleet serves its UI, its admin API and the agent endpoints on one listener and cannot turn the
UI off, so everything not listed here (`/api/v1/fleet/*`, `/api/latest/*`, device and desktop
paths, `/assets`) must stay unreachable from agents' networks.
"""

from __future__ import annotations

import re
from typing import Literal
from urllib.parse import unquote

from api.core.config import settings

#: osquery (enroll, config, distributed read/write, log) and orbit (enroll, config, ping, ...).
PREFIXES: tuple[str, ...] = ("/api/osquery/", "/api/v1/osquery/", "/api/fleet/orbit/")

#: The methods osquery and orbit use on PREFIXES. The relay mounts only these. The gateway does
#: not filter methods on those prefixes, so on any other method the relay is the stricter one.
PREFIX_METHODS = frozenset({"GET", "POST", "HEAD"})

#: fleetd's device-token check (#97, Decision 2): HEAD only, an exact path, status only.
DEVICE_PING = re.compile(r"^/api/latest/fleet/device/[A-Za-z0-9-]{1,64}/ping$")

#: The gateway's guard on `$request_uri`, verbatim. Checked on the path AND the query as the
#: client sent them, before any decoding: proxying forwards that raw form, so a request that only
#: matches an allowed prefix once `..`, `%2e`, `%2f`, a backslash or `//` is normalised would
#: otherwise reach Fleet somewhere else. No osquery or orbit request contains any of these.
REFUSE_RAW = re.compile(r"(\.\.|%2e|%2f|%5c|\\|//)", re.I)

Decision = Literal["proxy", "refuse"]


def relay_enabled() -> bool:
    """The 443 relay is on: AGENT_RELAY_ENABLED (default true) and a bundled Fleet to relay to."""
    return bool(settings.agent_relay_enabled and settings.fleet_internal_url.strip())


def prefix_of(path: str) -> str | None:
    """Which allowed prefix (or "device-ping") a decoded path falls under, for logging."""
    for p in PREFIXES:
        if path.startswith(p):
            return p
    return "device-ping" if DEVICE_PING.match(path) else None


def decide(method: str, raw_target: str) -> Decision:
    """`raw_target` is the request target exactly as received: the undecoded path, plus
    `?query` if there is one (nginx's `$request_uri`)."""
    if REFUSE_RAW.search(raw_target):
        return "refuse"
    # nginx matches locations on the decoded path. The guard above already refused the encodings
    # that could change the shape of the path (dots, slashes, backslashes), so decoding here only
    # turns `%41` into `A`, as nginx does.
    path = unquote(raw_target.split("?", 1)[0])
    method = method.upper()
    if path.startswith(PREFIXES):
        return "proxy" if method in PREFIX_METHODS else "refuse"
    if DEVICE_PING.match(path):
        return "proxy" if method == "HEAD" else "refuse"
    return "refuse"


__all__ = ["DEVICE_PING", "PREFIXES", "PREFIX_METHODS", "REFUSE_RAW", "decide", "prefix_of",
           "relay_enabled"]
