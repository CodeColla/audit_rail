"""The visitor's address for rate limiting, safe against forged X-Forwarded-For (#33).

A client controls everything it puts in X-Forwarded-For; a proxy only APPENDS the address it
saw. So the header is read only when the request came through a configured proxy
(FORWARDED_ALLOW_IPS), and then from the right: the first hop that is not itself a trusted
proxy is the client. The left-most value — the one a client can choose — never decides.

This does not rely on uvicorn's --forwarded-allow-ips being right. When uvicorn has already
rewritten the client from the header (it then reports port 0, which no real TCP peer has), the
peer it saw was a proxy uvicorn trusted, so the header is walked again here with our own list.
uvicorn trusting "*" therefore cannot let the left-most value through either.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

from starlette.requests import Request

from api.core.config import settings
from api.core.logging import logger

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network


@lru_cache(maxsize=8)
def trusted_proxies(raw: str) -> tuple[_Net, ...]:
    nets: list[_Net] = []
    for part in (p.strip() for p in (raw or "").split(",")):
        if not part:
            continue
        if part == "*":
            logger.warning("FORWARDED_ALLOW_IPS contains '*', which would let any client choose "
                           "its own address; it is ignored. List the proxy's IP or CIDR instead.")
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            logger.warning(f"FORWARDED_ALLOW_IPS entry {part!r} is not an IP or CIDR; ignored.")
    return tuple(nets)


def _is_trusted(host: str, nets: tuple[_Net, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def _forwarded_hops(request: Request) -> list[str]:
    # Several X-Forwarded-For headers are one list, in order (RFC 7230 §3.2.2).
    hops: list[str] = []
    for value in request.headers.getlist("x-forwarded-for"):
        hops.extend(h.strip() for h in value.split(",") if h.strip())
    return hops


def client_ip(request: Request, allow: str | None = None) -> str:
    nets = trusted_proxies(settings.forwarded_allow_ips if allow is None else allow)
    peer, port = request.client if request.client else ("unknown", None)
    rewritten_by_uvicorn = port == 0
    if not (rewritten_by_uvicorn or _is_trusted(peer, nets)):
        return peer
    for hop in reversed(_forwarded_hops(request)):
        if not _is_trusted(hop, nets):
            return hop
    return peer
