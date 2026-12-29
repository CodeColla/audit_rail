"""#96 — Fleet agents report in over 443 through the agent relay inside the API.

The relay is driven straight through the ASGI app with hand-built scopes: an HTTP client would
normalise `..` and `//` out of the path before the app ever saw it, and the raw path is exactly
what the hardening has to judge. "Fleet" is an httpx transport that consumes the request body as
the async stream it is, so a body the relay buffered whole would show up as one giant chunk.

Covers: the shared allow-list and its parity with gateway.nginx.conf, raw-path hardening, 404 for
non-agent Fleet paths, the HEAD-only device ping, the toggle, streaming (12 MiB through, 17 MiB
refused), header filtering and X-Forwarded-For, gzip passthrough, the in-flight cap, no database
use, no shadowed route, logging, the builder's three trust modes, the Add-server transport and
custom-CA routes (with two-tenant isolation), and the migration.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import gzip
import hashlib
import json
import logging
import os
import types
from pathlib import Path
from urllib.parse import unquote

import anyio
import httpx
import pytest
from sqlalchemy import event, text as sqltext

from tests.test_56_fleet_agent import (CA_PEM, PUBLIC, _apply as _apply_56, _bind, _gateway_decision,
                                       _load, _org, _owner, _q, _scalar, _shape)
from tests.test_rbac import _member_with_role

REPO = Path(__file__).resolve().parent.parent
FLEET = "http://fleet.test:8080"
MIG = REPO / "db" / "migrations" / "96-agent-relay-transport.sql"
MiB = 1024 * 1024


# ── a fake Fleet and an ASGI driver ────────────────────────────────────────────────────

class FakeFleet(httpx.AsyncBaseTransport):
    """Records what reaches Fleet. Bodies are read chunk by chunk, never materialised first."""

    def __init__(self):
        self.seen: list[dict] = []
        self.respond = None             # (request, record) -> httpx.Response
        self.hold: asyncio.Event | None = None
        self.entered = 0
        self.fail: Exception | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        rec = {"method": request.method, "raw_path": request.url.raw_path.decode(),
               "headers": dict(request.headers), "size": 0, "max_chunk": 0, "chunks": 0,
               "sha256": hashlib.sha256(), "body": b""}
        self.seen.append(rec)
        self.entered += 1
        if self.fail:
            raise self.fail
        async for chunk in request.stream:
            rec["size"] += len(chunk)
            rec["chunks"] += 1
            rec["max_chunk"] = max(rec["max_chunk"], len(chunk))
            rec["sha256"].update(chunk)
            if rec["size"] <= 64 * 1024:
                rec["body"] += chunk
        if self.hold is not None:
            await self.hold.wait()
        resp = self.respond(request, rec) if self.respond else httpx.Response(
            200, json={"node_key": "nk", "node_invalid": False},
            headers={"X-Fleet-Capabilities": "orbit_endpoints,token_rotation",
                     "Set-Cookie": "fleet=1", "Server": "fleet"})
        if resp.is_stream_consumed:
            # Like a real transport: a response the relay must stream, not one already read.
            resp = httpx.Response(resp.status_code, headers=resp.headers,
                                  stream=_Body([resp.content]))
        return resp


class _Body(httpx.AsyncByteStream):
    def __init__(self, parts):
        self.parts = parts

    async def __aiter__(self):
        for part in self.parts:
            yield part


def _chunks(total: int, size: int = 64 * 1024):
    block = bytes(range(256)) * (size // 256)
    sent = 0
    while sent < total:
        n = min(size, total - sent)
        yield block[:n]
        sent += n


async def _acall(method: str, raw_path: str, *, query: str = "", headers=(), body=(),
                 client=("203.0.113.7", 40000)) -> dict:
    from api.main import app
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"},
             "http_version": "1.1", "method": method, "scheme": "http",
             "path": unquote(raw_path), "raw_path": raw_path.encode("latin-1"),
             "query_string": query.encode("latin-1"), "root_path": "",
             "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers],
             "client": client, "server": ("ar.test", 443)}
    it = iter(body if not isinstance(body, (bytes, bytearray)) else [bytes(body)])
    done = False

    async def receive():
        nonlocal done
        if done:
            await anyio.sleep(3600)
        try:
            return {"type": "http.request", "body": next(it), "more_body": True}
        except StopIteration:
            done = True
            return {"type": "http.request", "body": b"", "more_body": False}

    out = {"status": None, "headers": {}, "body": b"", "chunks": 0}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
            out["headers"] = {k.decode(): v.decode() for k, v in msg["headers"]}
        elif msg["type"] == "http.response.body":
            out["body"] += msg.get("body", b"")
            out["chunks"] += 1

    await app(scope, receive, send)
    return out


def _call(*a, **kw) -> dict:
    return anyio.run(lambda: _acall(*a, **kw))


@pytest.fixture
def fleet(app_client, monkeypatch):
    from api.core.config import settings
    from api.routers import agent_relay
    fake = FakeFleet()
    agent_relay.reset()
    monkeypatch.setattr(agent_relay, "TRANSPORT", fake)
    monkeypatch.setattr(settings, "fleet_internal_url", FLEET)
    monkeypatch.setattr(settings, "agent_relay_enabled", True)
    yield fake
    agent_relay.reset()


# ── the shared allow-list, and parity with the 8443 gateway ────────────────────────────

# (method, raw request target, expected). One table for both transports.
MATRIX = [
    ("POST", "/api/osquery/enroll", "proxy"),
    ("POST", "/api/osquery/config", "proxy"),
    ("POST", "/api/osquery/distributed/read", "proxy"),
    ("POST", "/api/osquery/distributed/write", "proxy"),
    ("POST", "/api/osquery/log", "proxy"),
    ("POST", "/api/v1/osquery/enroll", "proxy"),
    ("POST", "/api/v1/osquery/log", "proxy"),
    ("GET", "/api/v1/osquery/carve/block", "proxy"),
    ("POST", "/api/fleet/orbit/enroll", "proxy"),
    ("POST", "/api/fleet/orbit/config", "proxy"),
    ("POST", "/api/fleet/orbit/device_token", "proxy"),
    ("HEAD", "/api/fleet/orbit/ping", "proxy"),
    ("GET", "/api/fleet/orbit/ping", "proxy"),
    ("POST", "/api/osquery/log?node_key=abc", "proxy"),
    ("POST", "/api/%6fsquery/log", "proxy"),                 # nginx decodes %6f to o as well
    ("HEAD", "/api/latest/fleet/device/abc-123/ping", "proxy"),
    ("HEAD", "/api/latest/fleet/device/" + "A1-" * 21 + "x/ping", "proxy"),   # 64 chars
    ("GET", "/api/latest/fleet/device/abc-123/ping", "refuse"),
    ("POST", "/api/latest/fleet/device/abc-123/ping", "refuse"),
    ("HEAD", "/api/latest/fleet/device/" + "a" * 65 + "/ping", "refuse"),
    ("HEAD", "/api/latest/fleet/device/a_b/ping", "refuse"),
    ("HEAD", "/api/latest/fleet/device/abc/ping/", "refuse"),
    ("HEAD", "/api/latest/fleet/device/abc/desktop", "refuse"),
    ("GET", "/api/latest/fleet/device/abc", "refuse"),
    ("HEAD", "/api/v1/fleet/device/abc/ping", "refuse"),
    ("GET", "/api/fleet/device/abc/desktop", "refuse"),
    ("GET", "/api/latest/fleet/config", "refuse"),
    ("GET", "/api/v1/fleet/me", "refuse"),
    ("POST", "/api/v1/fleet/login", "refuse"),
    ("POST", "/api/v1/setup", "refuse"),
    ("GET", "/", "refuse"),
    ("GET", "/assets/app.js", "refuse"),
    ("GET", "/api/v1/osquery", "refuse"),     # real nginx: 301 to the slash form, not proxied
    ("GET", "/api/fleet/orbitx", "refuse"),
    ("POST", "/api/osquery/../v1/fleet/me", "refuse"),
    ("POST", "/api/osquery/%2e%2e/v1/fleet/me", "refuse"),
    ("POST", "/api/osquery/%2E%2E/v1/fleet/me", "refuse"),
    ("POST", "/api/fleet/orbit/..%2F..%2Fapi/v1/fleet/me", "refuse"),
    ("POST", "/api/osquery\\..\\v1/fleet/me", "refuse"),
    ("POST", "/api/osquery/%5cx", "refuse"),
    ("POST", "//api/osquery/log", "refuse"),
    ("POST", "/api/osquery//log", "refuse"),
    ("POST", "/api/osquery/log?x=..", "refuse"),             # the query is judged too
    ("POST", "/api/osquery/log?next=%2f", "refuse"),
]


@pytest.mark.parametrize("method,target,expected", MATRIX)
def test_allow_list_matrix(method, target, expected):
    from api.domain.agent_paths import decide
    assert decide(method, target) == expected


@pytest.mark.parametrize("method,target,expected", MATRIX)
def test_gateway_and_relay_agree(method, target, expected):
    """The 8443 gateway (gateway.nginx.conf, parsed) and the 443 relay (decide()) give the same
    answer on every row, so the two transports cannot drift apart."""
    gateway = _gateway_decision(target, method)
    assert {"proxy": "proxy", "403": "refuse"}[gateway] == expected, (method, target, gateway)


def test_the_relay_is_stricter_only_on_methods_agents_never_use():
    from api.domain.agent_paths import PREFIX_METHODS, decide
    assert PREFIX_METHODS == {"GET", "POST", "HEAD"}
    for method in ("PUT", "DELETE", "PATCH"):
        assert decide(method, "/api/osquery/log") == "refuse"
        assert _gateway_decision("/api/osquery/log", method) == "proxy"   # documented difference


def test_allow_list_constants_match_the_gateway_file():
    from api.domain import agent_paths as ap
    text = (REPO / "_docker" / "agent" / "gateway.nginx.conf").read_text()
    for prefix in ap.PREFIXES:
        assert f"location ^~ {prefix} {{" in text
    assert f'location ~ "{ap.DEVICE_PING.pattern}" {{' in text
    # nginx unescapes `\\` to `\` when it reads the file (checked against nginx 1.27), so the
    # file holds the PCRE pattern with each literal backslash doubled.
    import re
    guard = re.search(r'if \(\$request_uri ~\* "([^"]+)"\)', text)[1]
    assert guard.replace("\\\\", "\\") == ap.REFUSE_RAW.pattern


# ── the relay: routing, hardening, toggle ──────────────────────────────────────────────

def test_agent_paths_are_proxied_with_method_path_query_and_body(fleet):
    r = _call("POST", "/api/v1/osquery/distributed/write", query="a=1&b=two",
              headers=[("content-type", "application/json"), ("content-length", "11")],
              body=[b'{"queries":', b"}"])
    assert r["status"] == 200, r
    assert json.loads(r["body"]) == {"node_key": "nk", "node_invalid": False}
    up = fleet.seen[-1]
    assert (up["method"], up["raw_path"]) == ("POST", "/api/v1/osquery/distributed/write?a=1&b=two")
    assert up["body"] == b'{"queries":}' and up["headers"]["content-length"] == "11"
    assert up["headers"]["host"] == "fleet.test:8080"
    assert r["headers"]["cache-control"] == "no-store"
    assert r["headers"]["x-fleet-capabilities"] == "orbit_endpoints,token_rotation"
    assert "set-cookie" not in r["headers"] and "server" not in r["headers"]


@pytest.mark.parametrize("raw", [
    "/api/osquery/%2e%2e/v1/fleet/me", "/api/osquery/%2E%2e/v1/fleet/me",
    "/api/v1/osquery/..%2F..%2Fapi/v1/fleet/me", "/api/fleet/orbit/%2fx", "/api/osquery/%5cx",
    "/api/osquery\\..\\v1/fleet/me", "/api/osquery//log", "/api/osquery/../v1/fleet/me"])
def test_raw_paths_that_normalise_elsewhere_are_403(fleet, raw):
    r = _call("POST", raw, body=b"{}", headers=[("content-length", "2")])
    assert r["status"] == 403, (raw, r)
    assert fleet.seen == []


def test_a_dangerous_query_string_is_403(fleet):
    assert _call("GET", "/api/osquery/config", query="x=%2e%2e")["status"] == 403
    assert _call("GET", "/api/osquery/config", query="x=a//b")["status"] == 403
    assert fleet.seen == []


@pytest.mark.parametrize("path", [
    "/api/v1/fleet/me", "/api/latest/fleet/config", "/api/fleet/device/x/desktop",
    "/api/latest/fleet/device/abc/desktop", "/api/v1/fleet/hosts", "/api/v1/setup"])
def test_non_agent_fleet_paths_have_no_route(fleet, path):
    for method in ("GET", "POST"):
        assert _call(method, path)["status"] in (404, 405), (method, path)
    assert fleet.seen == []


def test_lookalike_prefixes_are_refused_not_redirected(fleet):
    for path in ("/api/v1/osquery", "/api/osqueryx/log", "/api/fleet/orbitx", "/api/fleet/orbit"):
        r = _call("GET", path)
        assert r["status"] == 403, (path, r)
    assert fleet.seen == []


def test_device_ping_is_head_only_and_status_only(fleet):
    fleet.respond = lambda req, rec: httpx.Response(200, content=b"should not be forwarded")
    r = _call("HEAD", "/api/latest/fleet/device/0f8c7e2a-1b3d-4c5e-9f00-aabbccddeeff/ping")
    assert r["status"] == 200 and r["body"] == b""
    assert fleet.seen[-1]["method"] == "HEAD"
    assert fleet.seen[-1]["raw_path"] == "/api/latest/fleet/device/0f8c7e2a-1b3d-4c5e-9f00-aabbccddeeff/ping"
    fleet.respond = lambda req, rec: httpx.Response(401)
    assert _call("HEAD", "/api/latest/fleet/device/expired/ping")["status"] == 401
    n = len(fleet.seen)
    assert _call("GET", "/api/latest/fleet/device/abc/ping")["status"] in (404, 405)
    assert _call("POST", "/api/latest/fleet/device/abc/ping")["status"] in (404, 405)
    assert _call("HEAD", "/api/latest/fleet/device/a_b/ping")["status"] == 403
    assert _call("HEAD", "/api/latest/fleet/device/" + "a" * 65 + "/ping")["status"] == 403
    assert len(fleet.seen) == n


@pytest.mark.parametrize("enabled,url", [(False, FLEET), (True, ""), (False, "")])
def test_off_or_without_bundled_fleet_every_relay_path_is_404(fleet, monkeypatch, enabled, url):
    from api.core.config import settings
    monkeypatch.setattr(settings, "agent_relay_enabled", enabled)
    monkeypatch.setattr(settings, "fleet_internal_url", url)
    unknown = _call("GET", "/api/no-such-route")
    assert unknown["status"] == 404
    for method, path in (("POST", "/api/osquery/enroll"), ("POST", "/api/v1/osquery/log"),
                         ("GET", "/api/fleet/orbit/config"), ("HEAD", "/api/fleet/orbit/ping"),
                         ("HEAD", "/api/latest/fleet/device/abc/ping"),
                         ("POST", "/api/osquery/%2e%2e/x")):
        r = _call(method, path)
        assert r["status"] == 404, (method, path, r)
        if method != "HEAD":
            assert json.loads(r["body"]) == json.loads(unknown["body"])
    assert fleet.seen == []


def test_no_auditrail_auth_is_needed_and_none_is_forwarded(fleet, app_client):
    from tests.conftest import token
    jwt = token(app_client, "admin@kiam.example", "secret1")
    r = _call("POST", "/api/osquery/enroll", body=b"{}", headers=[
        ("content-length", "2"), ("content-type", "application/json"),
        ("authorization", f"Bearer {jwt}"), ("cookie", "session=abc; ar=1"),
        ("connection", "keep-alive, x-secret"), ("x-secret", "1"), ("keep-alive", "timeout=5"),
        ("te", "trailers"), ("upgrade", "h2c"), ("proxy-authorization", "Basic eA=="),
        ("x-forwarded-host", "evil.example"), ("accept", "application/json"),
        ("accept-encoding", "gzip"), ("user-agent", "osquery/5.24.1"),
        ("x-fleet-capabilities", "escrow_buddy")])
    assert r["status"] == 200
    h = fleet.seen[-1]["headers"]
    for gone in ("authorization", "cookie", "connection", "x-secret", "keep-alive", "te",
                 "upgrade", "proxy-authorization", "x-forwarded-host"):
        assert gone not in h, gone
    assert jwt not in json.dumps(h)
    assert (h["accept"], h["accept-encoding"], h["user-agent"]) == (
        "application/json", "gzip", "osquery/5.24.1")
    assert h["content-type"] == "application/json" and h["x-fleet-capabilities"] == "escrow_buddy"
    assert (h["x-forwarded-proto"], h["x-forwarded-for"], h["x-real-ip"]) == (
        "https", "203.0.113.7", "203.0.113.7")


def test_no_accept_encoding_is_invented(fleet):
    _call("POST", "/api/osquery/config", body=b"{}", headers=[("content-length", "2")])
    h = fleet.seen[-1]["headers"]
    assert "accept-encoding" not in h and "user-agent" not in h


def test_x_forwarded_for_honours_forwarded_allow_ips(fleet, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "forwarded_allow_ips", "10.0.0.0/8")
    xff = [("x-forwarded-for", "198.51.100.66, 192.0.2.44")]
    # through the customer's nginx (a trusted proxy): the right-most untrusted hop
    _call("POST", "/api/osquery/log", headers=xff, client=("10.0.0.9", 51000))
    assert fleet.seen[-1]["headers"]["x-forwarded-for"] == "192.0.2.44"
    assert fleet.seen[-1]["headers"]["x-real-ip"] == "192.0.2.44"
    # straight from an untrusted peer: its header is ignored, never forwarded as-is
    _call("POST", "/api/osquery/log", headers=xff, client=("203.0.113.50", 51000))
    assert fleet.seen[-1]["headers"]["x-forwarded-for"] == "203.0.113.50"


def test_gzip_passes_through_both_ways(fleet):
    raw = json.dumps({"data": [{"name": "pack/x", "columns": {"a": "b"}}] * 200}).encode()
    gz = gzip.compress(raw)
    fleet.respond = lambda req, rec: httpx.Response(
        200, stream=_Body([gzip.compress(b'{"node_invalid":false}')]),
        headers={"Content-Encoding": "gzip", "Content-Type": "application/json"})
    r = _call("POST", "/api/osquery/log", body=[gz[:100], gz[100:]], headers=[
        ("content-encoding", "gzip"), ("content-type", "application/json"),
        ("content-length", str(len(gz))), ("accept-encoding", "gzip")])
    up = fleet.seen[-1]
    assert up["headers"]["content-encoding"] == "gzip"
    assert gzip.decompress(up["body"]) == raw
    assert r["headers"]["content-encoding"] == "gzip"
    assert gzip.decompress(r["body"]) == b'{"node_invalid":false}'


# ── streaming and limits ───────────────────────────────────────────────────────────────

def test_a_12_mib_chunked_log_streams_through_intact(fleet):
    total = 12 * MiB
    want = hashlib.sha256()
    for c in _chunks(total):
        want.update(c)
    r = _call("POST", "/api/v1/osquery/log", body=_chunks(total), headers=[
        ("transfer-encoding", "chunked"), ("content-type", "application/json")])
    assert r["status"] == 200, r
    up = fleet.seen[-1]
    assert up["size"] == total and up["sha256"].hexdigest() == want.hexdigest()
    # streamed: Fleet saw the client's 64 KiB pieces, not one 12 MiB buffer
    assert up["chunks"] >= 12 * 16 and up["max_chunk"] <= 64 * 1024
    assert up["headers"].get("transfer-encoding") == "chunked"


def test_a_streamed_response_is_not_buffered(fleet):
    fleet.respond = lambda req, rec: httpx.Response(200, stream=_Body([b"x" * 4096] * 50),
                                                    headers={"Content-Type": "application/json"})
    r = _call("POST", "/api/osquery/distributed/read", body=b"{}", headers=[("content-length", "2")])
    assert r["status"] == 200 and len(r["body"]) == 50 * 4096 and r["chunks"] >= 50


def test_a_17_mib_body_is_413(fleet):
    r = _call("POST", "/api/osquery/log", body=_chunks(17 * MiB),
              headers=[("transfer-encoding", "chunked")])
    assert r["status"] == 413, r
    assert fleet.seen[-1]["size"] <= 16 * MiB           # cut off at the limit, never all of it
    r = _call("POST", "/api/osquery/log", headers=[("content-length", str(17 * MiB))])
    assert r["status"] == 413
    assert len(fleet.seen) == 1                         # refused before Fleet on Content-Length
    assert _call("POST", "/api/osquery/log", headers=[("content-length", "12x")])["status"] == 400


def test_exactly_16_mib_is_allowed(fleet):
    r = _call("POST", "/api/osquery/log", body=_chunks(16 * MiB),
              headers=[("content-length", str(16 * MiB))])
    assert r["status"] == 200 and fleet.seen[-1]["size"] == 16 * MiB


def test_a_full_relay_answers_503_with_retry_after(fleet, monkeypatch):
    from api.routers import agent_relay
    monkeypatch.setattr(agent_relay, "MAX_IN_FLIGHT", 2)

    async def scenario():
        fleet.hold = asyncio.Event()
        held = [asyncio.create_task(_acall("POST", "/api/osquery/distributed/read"))
                for _ in range(2)]
        for _ in range(200):
            if fleet.entered == 2:
                break
            await asyncio.sleep(0.01)
        busy = await _acall("POST", "/api/osquery/distributed/read")
        fleet.hold.set()
        done = [await t for t in held]
        fleet.hold = None
        after = await _acall("POST", "/api/osquery/distributed/read")
        return busy, done, after

    busy, done, after = anyio.run(scenario)
    assert busy["status"] == 503 and busy["headers"]["retry-after"] == "5"
    assert [d["status"] for d in done] == [200, 200]
    assert after["status"] == 200 and agent_relay._in_flight == 0


def test_fleet_down_or_slow_is_502_or_504_and_frees_the_slot(fleet):
    from api.routers import agent_relay
    fleet.fail = httpx.ConnectError("refused")
    assert _call("POST", "/api/osquery/log")["status"] == 502
    fleet.fail = httpx.ReadTimeout("slow")
    assert _call("POST", "/api/osquery/log")["status"] == 504
    assert agent_relay._in_flight == 0


def test_a_response_that_breaks_off_frees_the_slot(fleet):
    from api.routers import agent_relay

    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{"partial":'
            raise httpx.ReadError("connection reset")
    fleet.respond = lambda req, rec: httpx.Response(200, stream=Broken())
    r = _call("POST", "/api/osquery/distributed/read", body=b"{}", headers=[("content-length", "2")])
    assert r["status"] == 200 and r["body"] == b'{"partial":'
    assert agent_relay._in_flight == 0


def test_the_relay_never_touches_the_database(fleet):
    from api.core.database import current_tenant_id, engine
    checkouts = []
    listener = lambda *a: checkouts.append(1)  # noqa: E731
    event.listen(engine, "checkout", listener)
    try:
        seen_tenant = []
        fleet.respond = lambda req, rec: (seen_tenant.append(current_tenant_id()),
                                          httpx.Response(200, json={}))[1]
        _call("POST", "/api/osquery/enroll", body=b"{}", headers=[("content-length", "2")])
        _call("HEAD", "/api/latest/fleet/device/abc/ping")
        _call("POST", "/api/osquery/%2e%2e/x")
        _call("POST", "/api/osquery/log", headers=[("content-length", str(17 * MiB))])
    finally:
        event.remove(engine, "checkout", listener)
    assert checkouts == [] and seen_tenant == [None, None]


def test_relay_routes_shadow_nothing_and_nothing_shadows_them():
    from fastapi.routing import APIRoute
    from api.main import app
    from api.routers import agent_relay
    relay_endpoints = {agent_relay.relay, agent_relay.device_ping}
    ours = [r for r in app.routes if isinstance(r, APIRoute) and r.endpoint in relay_endpoints]
    others = [r for r in app.routes if hasattr(r, "path_regex") and r not in ours]
    assert len(ours) == 4
    for path in ("/api/osquery/enroll", "/api/v1/osquery/log", "/api/fleet/orbit/config",
                 "/api/latest/fleet/device/abc/ping", "/api/v1/osquery", "/api/fleet/orbitx"):
        assert [r.path for r in others if r.path_regex.match(path)] == [], path
    for r in others:
        sample = r.path.replace("{", "").replace("}", "").replace(":path", "")
        assert not any(o.path_regex.match(sample) for o in ours), r.path
        first = r.path.split("/")[2] if r.path.startswith("/api/") else ""
        assert first not in ("osquery", "v1", "fleet", "latest"), r.path


def test_logs_carry_no_body_query_or_device_token(fleet):
    from loguru import logger
    lines: list[str] = []
    sink = logger.add(lambda m: lines.append(str(m)), level="DEBUG")
    try:
        _call("HEAD", "/api/latest/fleet/device/devtoken-5f3a9c/ping")
        _call("POST", "/api/osquery/log", query="node_key=NK-SECRET-1",
              body=b'{"secret":"BODY-SECRET-2"}', headers=[("content-length", "26")])
        _call("POST", "/api/osquery/%2e%2e/x", query="node_key=NK-SECRET-3")
    finally:
        logger.remove(sink)
    text = "\n".join(lines)
    assert "agent relay" in text
    for secret in ("devtoken-5f3a9c", "NK-SECRET", "BODY-SECRET", "node_key"):
        assert secret not in text, secret


def test_refusal_warnings_are_rate_limited(fleet):
    from loguru import logger
    lines: list[str] = []
    sink = logger.add(lambda m: lines.append(str(m)), level="WARNING")
    try:
        for _ in range(5):
            _call("POST", "/api/osquery/%2e%2e/x")
    finally:
        logger.remove(sink)
    assert len([ln for ln in lines if "agent relay" in ln]) == 1


def test_uvicorn_access_log_drops_relay_paths():
    from api.core.logging import AgentRelayAccessFilter, install_access_log_filter
    install_access_log_filter()
    install_access_log_filter()
    access = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, AgentRelayAccessFilter) for f in access.filters) == 1

    def rec(path):
        return logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
                                 '%s - "%s %s HTTP/%s" %d', ("1.2.3.4:5", "HEAD", path, "1.1", 200),
                                 None)
    f = AgentRelayAccessFilter()
    assert not f.filter(rec("/api/latest/fleet/device/devtoken/ping"))
    assert not f.filter(rec("/api/osquery/log?node_key=x"))
    assert not f.filter(rec("/api/fleet/orbit/ping"))
    assert f.filter(rec("/api/servers"))
    assert f.filter(rec("/api/latest/fleet/device/abc/desktop"))


# No custom marker: the repo registers none, and an unknown one only adds a warning.
@pytest.mark.skipif(not os.environ.get("FLEET_LIVE_URL"), reason="FLEET_LIVE_URL is not set")
def test_live_round_trip_against_a_real_fleet(app_client, monkeypatch):
    """Optional: FLEET_LIVE_URL=http://<a disposable Fleet>:8080. Never a production Fleet."""
    url = os.environ["FLEET_LIVE_URL"]
    from api.core.config import settings
    from api.routers import agent_relay
    agent_relay.reset()
    monkeypatch.setattr(agent_relay, "TRANSPORT", None)
    monkeypatch.setattr(settings, "fleet_internal_url", url)
    monkeypatch.setattr(settings, "agent_relay_enabled", True)
    try:
        assert _call("HEAD", "/api/fleet/orbit/ping")["status"] == 200
        r = _call("POST", "/api/osquery/enroll", body=b'{"enroll_secret":"not-a-real-secret"}',
                  headers=[("content-type", "application/json"), ("content-length", "37")])
        assert r["status"] == 401 and json.loads(r["body"]).get("node_invalid") is True
    finally:
        agent_relay.reset()


# ── certificates for the trust modes ───────────────────────────────────────────────────

def _cert(*, ca: bool, cn: str = "Example Corp Root CA") -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _key_pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()


CA_A = _cert(ca=True)
CA_B = _cert(ca=True, cn="Example Corp Issuing CA")
LEAF = _cert(ca=False, cn="audit.example.com")


# ── the package builder's three trust modes ────────────────────────────────────────────

@pytest.fixture
def builder(tmp_path, monkeypatch):
    b = _load("builder_server")
    pki, builds = tmp_path / "pki", tmp_path / "builds"
    pki.mkdir()
    (pki / "ca.pem").write_text(CA_PEM)
    monkeypatch.setattr(b, "PKI", pki)
    monkeypatch.setattr(b, "BUILDS", builds)
    monkeypatch.setattr(b, "REPO", types.SimpleNamespace(
        ensure=lambda: None, roots=lambda: '{"signed":{}}', versions=lambda: {}))
    calls: list[dict] = []

    def run(cmd, cwd, env, capture_output, text, timeout):
        cert = cmd[cmd.index("--fleet-certificate") + 1] if "--fleet-certificate" in cmd else None
        calls.append({"cmd": cmd, "cert": cert, "cert_text": Path(cert).read_text() if cert else None})
        out = Path(cwd) / "build" / cmd[cmd.index("--outfile") + 1]
        out.parent.mkdir()
        out.write_bytes(b"package")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(b.subprocess, "run", run)
    b.calls = calls
    return b


BASE = {"type": "deb", "enroll_secret": "s" * 32, "label": "web"}


def test_builder_internal_mode_pins_the_internal_ca(builder):
    meta = builder.build({**BASE, "fleet_url": "https://auditrail.corp.lan:8443"})
    call = builder.calls[-1]
    assert call["cert"] == str(builder.PKI / "ca.pem") and meta["ca_mode"] == "INTERNAL"
    cmd = call["cmd"]
    assert cmd[cmd.index("--fleet-url") + 1] == "https://auditrail.corp.lan:8443"
    assert "--disable-updates" in cmd
    meta = builder.build({**BASE, "fleet_url": "https://auditrail.corp.lan:8443", "ca_mode": "INTERNAL"})
    assert builder.calls[-1]["cert"] == str(builder.PKI / "ca.pem")


def test_builder_system_mode_omits_the_certificate(builder):
    meta = builder.build({**BASE, "fleet_url": "https://audit.example.com", "ca_mode": "SYSTEM"})
    cmd = builder.calls[-1]["cmd"]
    assert "--fleet-certificate" not in cmd and meta["ca_mode"] == "SYSTEM"
    assert cmd[cmd.index("--fleet-url") + 1] == "https://audit.example.com"
    assert "--disable-updates" in cmd and "--update-roots" in cmd


def test_builder_custom_mode_bakes_in_only_the_parsed_certificates(builder):
    messy = "\n\n" + CA_A.replace("\n", "\r\n") + "\n" + CA_B + "\n"
    meta = builder.build({**BASE, "fleet_url": "https://audit.example.com", "ca_mode": "CUSTOM",
                          "ca_pem": messy})
    call = builder.calls[-1]
    assert meta["ca_mode"] == "CUSTOM" and call["cert"].endswith("custom-ca.pem")
    assert call["cert_text"] == CA_A + CA_B
    assert not Path(call["cert"]).exists()                  # the work dir is gone afterwards


@pytest.mark.parametrize("pem", [
    None, "", "not a certificate", LEAF, CA_A + LEAF, CA_A + _key_pem(), _key_pem(),
    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    CA_A + "trailing junk", CA_A * 70])
def test_builder_custom_mode_refuses_anything_but_ca_certificates(builder, pem):
    with pytest.raises(builder.Fail) as e:
        builder.build({**BASE, "fleet_url": "https://audit.example.com", "ca_mode": "CUSTOM",
                       "ca_pem": pem})
    assert e.value.status == 400
    assert builder.calls == []


def test_builder_accepts_the_443_url_form_and_rejects_bad_ones(builder):
    for url in ("https://audit.example.com", "https://10.0.0.5", "https://[fd00::5]",
                "https://audit.example.com:8444"):
        builder.build({**BASE, "fleet_url": url, "ca_mode": "SYSTEM"})
    for url in ("https://audit.example.com/", "https://audit.example.com/auditrail",
                "http://audit.example.com", "https://a.example.com?x=1"):
        with pytest.raises(builder.Fail):
            builder.build({**BASE, "fleet_url": url, "ca_mode": "SYSTEM"})
    with pytest.raises(builder.Fail):
        builder.build({**BASE, "fleet_url": "https://a.example.com", "ca_mode": "OS"})


# ── Add server: transport and trust ────────────────────────────────────────────────────

@pytest.fixture
def bundled(app_client, monkeypatch):
    from tests.test_56_fleet_agent import FakeStack
    from api.core.config import settings
    from api.domain import servers as srv
    from api.integrations import engine
    stack = FakeStack()
    monkeypatch.setattr(engine, "TRANSPORT", httpx.MockTransport(stack))
    monkeypatch.setattr(settings, "fleet_internal_url", "http://fleet.test:8080")
    monkeypatch.setattr(settings, "agent_builder_url", "http://builder.test:8090")
    monkeypatch.setattr(settings, "agent_public_url", PUBLIC)
    monkeypatch.setattr(settings, "agent_port", 8443)
    monkeypatch.setattr(settings, "agent_relay_enabled", True)
    monkeypatch.setattr(srv, "tls_pins", lambda url, timeout=5.0: ("pin", "ab" * 32))
    o = _org(app_client)
    _bind(monkeypatch, o["tid"])
    r = app_client.post("/api/servers/bundled/enable", headers=o["h"],
                        json={"lan_host": "auditrail.corp.lan, 10.0.0.5"})
    assert r.status_code == 200, r.text
    o["cid"], o["stack"] = r.json()["connector_id"], stack
    return o


def _builds(stack) -> list[dict]:
    return [json.loads(r.content) for r in stack.requests if r.url.path == "/v1/packages"]


def _enrol(client, o, **body):
    return client.post("/api/servers/enrollments", headers=o["h"],
                       json={"os": "DEB", "label": "web", **body})


def test_main_site_is_the_default_and_trusts_the_agent_ca_bundle(bundled, app_client):
    r = _enrol(app_client, bundled)
    assert r.status_code == 201, r.text
    e = app_client.get(f"/api/servers/enrollments/{r.json()['id']}", headers=bundled["h"]).json()
    assert e["status"] == "READY"
    assert (e["transport"], e["fleet_url"], e["ca_mode"], e["ca_sha256"]) == (
        "MAIN_SITE", PUBLIC, "SYSTEM", None)
    build = _builds(bundled["stack"])[-1]
    assert (build["fleet_url"], build["ca_mode"]) == (PUBLIC, "SYSTEM") and "ca_pem" not in build


def test_agent_port_keeps_the_8443_gateway_and_internal_ca(bundled, app_client):
    r = _enrol(app_client, bundled, transport="AGENT_PORT")
    assert r.status_code == 201, r.text
    row = _q("SELECT * FROM agent_enrollments WHERE id=:i", i=r.json()["id"])[0]
    assert (row["transport"], row["fleet_url"], row["ca_mode"], row["lan_host"]) == (
        "AGENT_PORT", "https://auditrail.corp.lan:8443", "INTERNAL", "auditrail.corp.lan")
    assert row["ca_sha256"] == hashlib.sha256(CA_PEM.encode()).hexdigest()
    assert _builds(bundled["stack"])[-1]["ca_mode"] == "INTERNAL"
    # lan_host picks one of the gateway certificate's names; it is no longer ignored
    r = _enrol(app_client, bundled, transport="AGENT_PORT", lan_host="10.0.0.5")
    assert r.status_code == 201 and r.json()["fleet_url"] == "https://10.0.0.5:8443"
    assert _builds(bundled["stack"])[-1]["fleet_url"] == "https://10.0.0.5:8443"
    r = _enrol(app_client, bundled, transport="AGENT_PORT", lan_host="other.corp.lan")
    assert r.status_code == 400 and "not on the gateway certificate" in r.json()["detail"]


@pytest.mark.parametrize("body", [
    {"transport": "AGENT_PORT", "ca_mode": "SYSTEM"}, {"transport": "AGENT_PORT", "ca_mode": "CUSTOM"},
    {"transport": "MAIN_SITE", "ca_mode": "INTERNAL"}, {"lan_host": "auditrail.corp.lan"}])
def test_transport_and_trust_must_fit_together(bundled, app_client, body):
    assert _enrol(app_client, bundled, **body).status_code == 400


def test_unknown_transport_or_mode_is_422(bundled, app_client):
    assert _enrol(app_client, bundled, transport="VPN").status_code == 422
    assert _enrol(app_client, bundled, ca_mode="OS").status_code == 422


def test_existing_rows_read_as_8443_internal(bundled, app_client):
    """A 1.5.0 row (no fleet_url) still builds against the connector's 8443 URL."""
    from api.domain import servers as srv
    eid = _enrol(app_client, bundled, transport="AGENT_PORT").json()["id"]
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE agent_enrollments SET status='BUILDING', fleet_url=NULL, "
                          "package_file_id=NULL, package_sha256=NULL WHERE id=:i"), {"i": eid})
    assert srv.build_enrollment(bundled["tid"], eid) == "READY"
    assert _builds(bundled["stack"])[-1]["fleet_url"] == "https://auditrail.corp.lan:8443"


def test_a_public_url_with_a_path_is_refused_with_what_to_do(bundled, app_client, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "agent_public_url", "https://ar.test/auditrail")
    r = _enrol(app_client, bundled)
    assert r.status_code == 409
    assert "has a path" in r.json()["detail"] and "AGENT_PUBLIC_URL=https://ar.test" in r.json()["detail"]
    s = app_client.get("/api/servers/bundled", headers=bundled["h"]).json()
    assert s["main_site_url"] is None and "has a path" in s["main_site_problem"]
    assert _enrol(app_client, bundled, transport="AGENT_PORT").status_code == 201


def test_main_site_url_forms(monkeypatch):
    from api.core.config import settings
    from api.domain import servers as srv
    monkeypatch.setattr(settings, "agent_public_url", "")
    for public, want in (("https://audit.example.com", "https://audit.example.com"),
                         ("https://audit.example.com/", "https://audit.example.com"),
                         ("https://audit.example.com:443", "https://audit.example.com"),
                         ("https://Audit.Example.com:8444", "https://audit.example.com:8444"),
                         ("https://[fd00::5]", "https://[fd00::5]")):
        monkeypatch.setattr(settings, "public_base_url", public)
        assert srv.main_site_url() == want, public
    for public in ("http://audit.example.com", "", "https://audit.example.com/x",
                   "https://audit.example.com/?a=1"):
        monkeypatch.setattr(settings, "public_base_url", public)
        with pytest.raises(srv.BundledError):
            srv.main_site_url()
    monkeypatch.setattr(settings, "agent_public_url", "https://agents.example.com")
    assert srv.main_site_url() == "https://agents.example.com"


def test_relay_off_refuses_main_site_packages(bundled, app_client, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "agent_relay_enabled", False)
    r = _enrol(app_client, bundled)
    assert r.status_code == 409 and "AGENT_RELAY_ENABLED" in r.json()["detail"]
    assert app_client.get("/api/servers/bundled", headers=bundled["h"]).json()["relay_enabled"] is False
    assert _enrol(app_client, bundled, transport="AGENT_PORT").status_code == 201


def test_bundled_state_describes_the_443_transport(bundled, app_client):
    s = app_client.get("/api/servers/bundled", headers=bundled["h"]).json()
    assert (s["relay_enabled"], s["main_site_url"], s["main_site_problem"]) == (True, PUBLIC, None)
    assert (s["custom_ca_sha256"], s["custom_ca_certs"]) == (None, [])
    summary = app_client.get("/api/servers/summary", headers=bundled["h"])
    if summary.status_code == 200:
        assert summary.json()["bundled"]["main_site_url"] == PUBLIC


def test_custom_ca_upload_and_custom_packages(bundled, app_client):
    assert _enrol(app_client, bundled, ca_mode="CUSTOM").status_code == 409   # nothing uploaded
    r = app_client.put("/api/servers/bundled/custom-ca", headers=bundled["h"],
                       json={"pem": CA_A + "\n" + CA_B})
    assert r.status_code == 200, r.text
    sha = r.json()["custom_ca_sha256"]
    assert sha == hashlib.sha256((CA_A + CA_B).encode()).hexdigest()
    assert [c["subject"] for c in r.json()["custom_ca_certs"]] == [
        "CN=Example Corp Root CA", "CN=Example Corp Issuing CA"]
    assert all(len(c["sha256"]) == 64 for c in r.json()["custom_ca_certs"])
    s = app_client.get("/api/servers/bundled", headers=bundled["h"]).json()
    assert s["custom_ca_sha256"] == sha and len(s["custom_ca_certs"]) == 2
    e = _enrol(app_client, bundled, ca_mode="CUSTOM").json()
    assert (e["transport"], e["ca_mode"], e["ca_sha256"]) == ("MAIN_SITE", "CUSTOM", sha)
    build = _builds(bundled["stack"])[-1]
    assert (build["ca_mode"], build["ca_pem"]) == ("CUSTOM", CA_A + CA_B)
    got = app_client.get(f"/api/servers/enrollments/{e['id']}", headers=bundled["h"]).json()
    assert got["status"] == "READY"
    # the activity log and the connector record the fingerprint, never the certificate in a log
    detail = _q("SELECT detail FROM activity_log WHERE action='server.custom_ca_set' "
                "AND tenant_id=:t", t=bundled["tid"])[0]["detail"]
    detail = json.loads(detail) if isinstance(detail, str) else detail
    assert detail["sha256"] == sha and "BEGIN CERTIFICATE" not in json.dumps(detail)
    # changed before the build ran: the build fails instead of baking in the wrong CA
    from api.domain import servers as srv
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE agent_enrollments SET status='BUILDING', package_file_id=NULL, "
                          "package_sha256=NULL, ca_sha256='0' WHERE id=:i"), {"i": e["id"]})
    assert srv.build_enrollment(bundled["tid"], e["id"]) == "FAILED"
    # cleared: new CUSTOM packages stop, the 443 default keeps working
    r = app_client.delete("/api/servers/bundled/custom-ca", headers=bundled["h"])
    assert r.status_code == 200 and r.json()["cleared"] is True
    assert app_client.get("/api/servers/bundled", headers=bundled["h"]).json()["custom_ca_sha256"] is None
    assert _enrol(app_client, bundled, ca_mode="CUSTOM").status_code == 409
    assert _enrol(app_client, bundled).status_code == 201
    assert app_client.delete("/api/servers/bundled/custom-ca", headers=bundled["h"]).json()["cleared"] is False
    assert _scalar("SELECT count(*) FROM activity_log WHERE action='server.custom_ca_cleared' "
                   "AND tenant_id=:t", t=bundled["tid"]) == 1


@pytest.mark.parametrize("pem", ["garbage", LEAF, CA_A + _key_pem(), _key_pem(), CA_A + LEAF,
                                 "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"])
def test_a_bad_custom_ca_is_400(bundled, app_client, pem):
    r = app_client.put("/api/servers/bundled/custom-ca", headers=bundled["h"], json={"pem": pem})
    assert r.status_code == 400, r.text
    assert app_client.get("/api/servers/bundled", headers=bundled["h"]).json()["custom_ca_sha256"] is None


def test_a_custom_ca_over_32_kb_is_refused(bundled, app_client):
    r = app_client.put("/api/servers/bundled/custom-ca", headers=bundled["h"], json={"pem": CA_A * 70})
    assert r.status_code in (400, 422)


def test_custom_ca_needs_connectors_edit(bundled, app_client):
    admin, _ = _member_with_role(app_client, bundled["tid"], "Admin")
    editor, _ = _member_with_role(app_client, bundled["tid"], "Editor")
    viewer, _ = _member_with_role(app_client, bundled["tid"], "Viewer")
    for h in (editor, viewer):
        assert app_client.put("/api/servers/bundled/custom-ca", headers=h, json={"pem": CA_A}).status_code == 403
        assert app_client.delete("/api/servers/bundled/custom-ca", headers=h).status_code == 403
        assert app_client.get("/api/servers/bundled", headers=h).status_code == 200
    assert app_client.put("/api/servers/bundled/custom-ca", headers=admin, json={"pem": CA_A}).status_code == 200
    assert app_client.delete("/api/servers/bundled/custom-ca", headers=admin).status_code == 200


def test_two_tenants_custom_ca_and_enrolment_rows_stay_apart(bundled, app_client):
    from api.core.database import engine, tenant_scope
    assert app_client.put("/api/servers/bundled/custom-ca", headers=bundled["h"],
                          json={"pem": CA_A}).status_code == 200
    eid = _enrol(app_client, bundled, ca_mode="CUSTOM").json()["id"]
    other = _org(app_client)
    # B cannot set, clear or see A's CA: the bundled Fleet is not B's
    assert app_client.put("/api/servers/bundled/custom-ca", headers=other["h"],
                          json={"pem": CA_B}).status_code == 404
    assert app_client.delete("/api/servers/bundled/custom-ca", headers=other["h"]).status_code == 404
    s = app_client.get("/api/servers/bundled", headers=other["h"]).json()
    assert s["custom_ca_sha256"] is None and s["custom_ca_certs"] == []
    assert app_client.get("/api/servers/bundled", headers=bundled["h"]).json()["custom_ca_sha256"] == \
        hashlib.sha256(CA_A.encode()).hexdigest()
    assert app_client.get(f"/api/servers/enrollments/{eid}", headers=other["h"]).status_code == 404
    assert app_client.get("/api/servers/enrollments", headers=other["h"]).json() == []
    assert _enrol(app_client, other).status_code == 409
    with tenant_scope(other["tid"]), engine.connect() as c:           # app_rw, under RLS
        assert c.execute(sqltext("SELECT count(*) FROM agent_enrollments WHERE ca_mode='CUSTOM'")).scalar() == 0
    with tenant_scope(bundled["tid"]), engine.connect() as c:
        assert c.execute(sqltext("SELECT ca_mode FROM agent_enrollments WHERE id=:i"), {"i": eid}).scalar() == "CUSTOM"
    with tenant_scope(other["tid"]), engine.begin() as c:
        assert c.execute(sqltext("UPDATE agent_enrollments SET transport='AGENT_PORT' WHERE id=:i"),
                         {"i": eid}).rowcount == 0
    assert _scalar("SELECT transport FROM agent_enrollments WHERE id=:i", i=eid) == "MAIN_SITE"


# ── migration ──────────────────────────────────────────────────────────────────────────

def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_runs_twice_and_matches_schema_sql(bundled, app_client):
    eid = _enrol(app_client, bundled).json()["id"]
    with _owner().connect() as c:
        expected = _shape(c)
    assert expected["rls"] == [(True, True)]
    cols = {r[0] for r in expected["cols"]}
    assert {"transport", "fleet_url", "ca_mode", "ca_sha256"} <= cols
    with _owner().connect() as c:
        tx = c.begin()
        try:
            for col in ("transport", "fleet_url", "ca_mode", "ca_sha256"):
                c.execute(sqltext(f"ALTER TABLE agent_enrollments DROP COLUMN {col}"))
            _apply(c)
            first = _shape(c)
            _apply(c)
            assert _shape(c) == first, "a second run changed something"
            assert first == expected, "the migration and db/schema.sql disagree"
            # every existing row is described truthfully: 8443, internal CA
            row = c.execute(sqltext("SELECT transport, fleet_url, ca_mode, ca_sha256 FROM "
                                    "agent_enrollments WHERE id=:i"), {"i": eid}).one()
            assert tuple(row) == ("AGENT_PORT", None, "INTERNAL", None)
            for bad in ("UPDATE agent_enrollments SET transport='VPN' WHERE id=:i",
                        "UPDATE agent_enrollments SET ca_mode='OS' WHERE id=:i"):
                sp = c.begin_nested()
                with pytest.raises(Exception):
                    c.execute(sqltext(bad), {"i": eid})
                sp.rollback()
        finally:
            tx.rollback()


def test_migration_on_top_of_56_alone(app_client):
    """From the 1.4.0 #56 table straight to 1.6.0, as test_56 does it."""
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("DROP TABLE agent_enrollments"))
            _apply_56(c)
            _apply(c)
            cols = {r[0] for r in _shape(c)["cols"]}
            assert {"transport", "fleet_url", "ca_mode", "ca_sha256"} <= cols
            assert _shape(c)["rls"] == [(True, True)]
        finally:
            tx.rollback()


def test_migration_refuses_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_header_names_the_1_6_0_order():
    head = MIG.read_text().split("\n\n", 1)[0]
    assert ("Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order "
            "(96, 91, 86, 85, 87, 93, 97, 95, 92).") in head


def test_schema_sql_tags_the_columns_in_place():
    schema = (REPO / "db" / "schema.sql").read_text()
    table = schema[schema.index("CREATE TABLE agent_enrollments"):]
    table = table[:table.index(");")]
    for col in ("transport", "fleet_url", "ca_mode", "ca_sha256"):
        line = next(ln for ln in table.splitlines() if ln.strip().startswith(col + " "))
        assert "-- [1.6.0 #96]" in line, line
    assert table.index("-- [1.6.0 #96 columns]") < table.index("    transport ")


def test_boot_sentinel_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hint = "-- add the columns by hand: psql -f db/migrations/96-agent-relay-transport.sql"
    assert {(t, c) for t, c, h in _REQUIRED_COLUMNS if h == hint} == {
        ("agent_enrollments", "transport"), ("agent_enrollments", "fleet_url"),
        ("agent_enrollments", "ca_mode"), ("agent_enrollments", "ca_sha256")}
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE agent_enrollments RENAME COLUMN ca_mode TO ca_mode_x"))
    try:
        with pytest.raises(RuntimeError, match="96-agent-relay-transport.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE agent_enrollments RENAME COLUMN ca_mode_x TO ca_mode"))
    _check_schema_drift()


def test_relay_settings_and_env_example():
    from api.core.config import Settings
    assert Settings.model_fields["agent_relay_enabled"].default is True
    env = (REPO / "_docker" / "env" / "api.env.example").read_text()
    assert "AGENT_RELAY_ENABLED" in env
