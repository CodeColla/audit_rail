"""#96 — the agent relay: Fleet agents report in over the site's own 443.

A customer's nginx already sends every `/api/*` request here, and every osquery/orbit path
starts with `/api`, so this router streams exactly those paths to the bundled Fleet on the
internal network (FLEET_INTERNAL_URL). Nothing else in the customer's nginx or firewall changes.
The 8443 gateway stays available; both use one allow-list, api/domain/agent_paths.py.

  • PUBLIC and unauthenticated: Fleet authenticates agents itself (enroll secret, node key).
    An AuditRail JWT or cookie is stripped, so it can never reach Fleet.
  • No database access at all: the tenant scope stays empty and nothing here touches `engine`.
  • `async def` and streamed both ways. A sync handler would hold a thread-pool slot for every
    check-in and starve the normal API on the single uvicorn worker.
  • Off (404, like any unknown route) unless FLEET_INTERNAL_URL is set and AGENT_RELAY_ENABLED
    is not false.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from starlette.requests import ClientDisconnect

from api.core.client_ip import client_ip
from api.core.config import settings
from api.core.logging import logger
from api.domain.agent_paths import decide, prefix_of, relay_enabled

router = APIRouter(tags=["agent relay"], include_in_schema=False)

#: The gateway's `client_max_body_size 16m`.
MAX_BODY = 16 * 1024 * 1024
#: Past this many relayed requests in flight, 503 + Retry-After, which osquery and orbit retry.
#: Not per IP: a NAT'd site puts every agent behind one address.
MAX_IN_FLIGHT = 64
RETRY_AFTER_SECONDS = 5
TIMEOUT = httpx.Timeout(connect=5.0, read=120.0, write=120.0, pool=5.0)
LIMITS = httpx.Limits(max_connections=100, max_keepalive_connections=20)

_FORWARD_REQUEST = ("content-type", "content-encoding", "content-length", "accept",
                    "accept-encoding", "user-agent")
_FORWARD_RESPONSE = ("content-type", "content-encoding", "content-length", "retry-after")
# orbit and Fleet negotiate features through X-Fleet-Capabilities in both directions; without
# it orbit assumes an old server and turns features off.
_FLEET_HEADER_PREFIX = "x-fleet-"

#: tests swap in a fake Fleet (an httpx.AsyncBaseTransport).
TRANSPORT: httpx.AsyncBaseTransport | None = None
_client: httpx.AsyncClient | None = None
_client_loop: asyncio.AbstractEventLoop | None = None
_in_flight = 0
_warned: dict[str, float] = {}


def _http() -> httpx.AsyncClient:
    # Lazy, one per event loop: the pool belongs to the loop that opened it. main.py uses
    # `lifespan=`, so a router on_shutdown would never run; the process exit closes it.
    global _client, _client_loop
    loop = asyncio.get_running_loop()
    if _client is None or _client_loop is not loop:
        _client = httpx.AsyncClient(transport=TRANSPORT, timeout=TIMEOUT, limits=LIMITS,
                                    follow_redirects=False, trust_env=False)
        _client_loop = loop
    return _client


def reset() -> None:
    """Forget the client and the counters (tests)."""
    global _client, _client_loop, _in_flight
    _client, _client_loop, _in_flight = None, None, 0
    _warned.clear()


class _Slot:
    """One of MAX_IN_FLIGHT. A plain counter is enough: acquire and release both run on the
    event loop with no await in between, and a full relay answers 503 rather than queueing."""

    def __init__(self) -> None:
        self.held = False

    def acquire(self) -> bool:
        global _in_flight
        if _in_flight >= MAX_IN_FLIGHT:
            return False
        _in_flight += 1
        self.held = True
        return True

    def release(self) -> None:
        global _in_flight
        if self.held:
            self.held = False
            _in_flight -= 1


def _warn(reason: str, message: str) -> None:
    """At most one line a minute per reason: a misbehaving site must not flood the log."""
    now = time.monotonic()
    if now - _warned.get(reason, -60.0) >= 60.0:
        _warned[reason] = now
        logger.warning(f"agent relay: {message}")


def _raw_target(scope) -> str:
    raw = scope.get("raw_path")
    path = raw.decode("latin-1") if raw else quote(scope["path"])
    qs = scope.get("query_string") or b""
    return f"{path}?{qs.decode('latin-1')}" if qs else path


def _not_found() -> Response:
    return JSONResponse({"detail": "Not Found"}, status_code=404)


def _refused(status: int, detail: str, **headers: str) -> Response:
    return JSONResponse({"detail": detail}, status_code=status,
                        headers={"Cache-Control": "no-store", **headers})


def _request_headers(request: Request) -> list[tuple[str, str]]:
    out = [(k, v) for k, v in request.headers.items()
           if k in _FORWARD_REQUEST or k.startswith(_FLEET_HEADER_PREFIX)]
    ip = client_ip(request)
    out += [("x-forwarded-for", ip), ("x-forwarded-proto", "https"), ("x-real-ip", ip)]
    return out


def _response_headers(upstream: httpx.Response) -> dict[str, str]:
    out = {k: v for k, v in upstream.headers.items()
           if k in _FORWARD_RESPONSE or k.startswith(_FLEET_HEADER_PREFIX)}
    out["cache-control"] = "no-store"
    return out


class _TooLarge(Exception):
    pass


class _Relayed(Response):
    """Fleet's response, streamed as it arrives. Closes the upstream and frees the slot
    however the response ends."""

    def __init__(self, upstream: httpx.Response, slot: _Slot, started: float, label: str):
        self.status_code = upstream.status_code
        self.background = None
        self.init_headers(_response_headers(upstream))
        self.upstream, self.slot, self.started, self.label = upstream, slot, started, label

    async def __call__(self, scope, receive, send) -> None:
        try:
            await send({"type": "http.response.start", "status": self.status_code,
                        "headers": self.raw_headers})
            if scope["method"] != "HEAD":
                try:
                    async for chunk in self.upstream.aiter_raw():
                        await send({"type": "http.response.body", "body": chunk, "more_body": True})
                except httpx.HTTPError as e:
                    # The status is already sent; ending here makes uvicorn drop the connection,
                    # which the agent treats as a failed request and retries.
                    _warn("upstream-body", f"Fleet's response broke off ({type(e).__name__})")
                    return
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            try:
                await self.upstream.aclose()
            finally:
                self.slot.release()
            logger.debug(f"agent relay {scope['method']} {self.label} {self.status_code} "
                         f"{(time.monotonic() - self.started) * 1000:.0f}ms")


async def _relay(request: Request, *, status_only: bool = False) -> Response:
    if not relay_enabled():
        return _not_found()
    method = request.method
    raw = _raw_target(request.scope)
    if decide(method, raw) != "proxy":
        _warn("refused", f"refused a {method} to a path outside the agent allow-list")
        return _refused(403, "Forbidden")
    length = request.headers.get("content-length")
    if length is not None:
        if not length.isdigit():
            return _refused(400, "bad Content-Length")
        if int(length) > MAX_BODY:
            _warn("too-large", f"refused a {int(length) // 1024} KiB body (limit 16 MiB)")
            return _refused(413, "request body too large")

    slot = _Slot()
    if not slot.acquire():
        _warn("busy", f"{MAX_IN_FLIGHT} agent requests already in flight; answering 503")
        return _refused(503, "busy, retry shortly", **{"Retry-After": str(RETRY_AFTER_SECONDS)})
    started = time.monotonic()
    label = prefix_of(request.url.path) or "?"
    over = {"limit": False}

    async def body():
        seen = 0
        async for chunk in request.stream():
            seen += len(chunk)
            if seen > MAX_BODY:
                over["limit"] = True
                raise _TooLarge()
            if chunk:
                yield chunk

    chunked = "chunked" in request.headers.get("transfer-encoding", "").lower()
    content = body() if (length not in (None, "0") or chunked) else None
    upstream_req = httpx.Request(method, settings.fleet_internal_url.rstrip("/") + raw,
                                 headers=_request_headers(request), content=content)
    try:
        upstream = await _http().send(upstream_req, stream=True)
    except BaseException as e:  # noqa: BLE001 — every failure becomes one generic status
        slot.release()
        if not isinstance(e, Exception):
            raise                                   # cancelled: the slot is free, nothing to answer
        if over["limit"] or isinstance(e, _TooLarge):
            _warn("too-large", "refused a streamed body over 16 MiB")
            return _refused(413, "request body too large")
        if isinstance(e, ClientDisconnect):
            return Response(status_code=400)
        if isinstance(e, httpx.TimeoutException):
            _warn("timeout", f"Fleet did not answer in time ({type(e).__name__})")
            return _refused(504, "the agent service did not answer in time")
        _warn("upstream", f"could not reach Fleet ({type(e).__name__})")
        return _refused(502, "the agent service is unavailable")

    if status_only:
        try:
            await upstream.aclose()
        finally:
            slot.release()
        logger.debug(f"agent relay {method} {label} {upstream.status_code} "
                     f"{(time.monotonic() - started) * 1000:.0f}ms")
        return Response(status_code=upstream.status_code, headers={"Cache-Control": "no-store"})
    return _Relayed(upstream, slot, started, label)


# The routes catch everything that merely starts like an agent path (no trailing slash
# required), so `/api/v1/osquery` or `/api/fleet/orbitX` reach decide() and get the gateway's
# 403 instead of Starlette's redirect to the slash form.
@router.api_route("/osquery{rest:path}", methods=["GET", "POST", "HEAD"])
@router.api_route("/v1/osquery{rest:path}", methods=["GET", "POST", "HEAD"])
@router.api_route("/fleet/orbit{rest:path}", methods=["GET", "POST", "HEAD"])
async def relay(request: Request, rest: str) -> Response:
    return await _relay(request)


@router.api_route("/latest/fleet/device/{token}/ping", methods=["HEAD"])
async def device_ping(request: Request, token: str) -> Response:
    return await _relay(request, status_only=True)
