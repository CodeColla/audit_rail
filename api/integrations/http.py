"""Outbound HTTP for connectors (#36): one `httpx.Client` per run with timeouts, bounded
retries with backoff, `Retry-After`, an optional per-connection CA bundle, and the SSRF guard.

**SSRF guard.** With `INTEGRATIONS_ALLOW_PRIVATE_TARGETS=false` (CloudPay), an EXTERNAL
connector may only reach public addresses: anything resolving to RFC 1918 (which covers
Docker's default bridge and user networks), loopback, link-local (169.254/16, cloud metadata),
CGNAT, multicast or reserved space is refused. It is checked for the base URL and for every
request, because a hostile server can hand back a `Link: <http://10.0.0.5/…>; rel="next"`.
Redirects are not followed for the same reason. BUNDLED connectors talk to sibling containers
by design and are exempt.

Every failure becomes a `ConnectorError` with a kind, an HTTP status and the request PATH only
(never the query string or host, which is where tokens leak).
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from typing import Any, Callable, Iterator
from urllib.parse import urljoin, urlsplit

import httpx

from api.core.config import settings
from api.integrations.base import ConnectorError

_RETRY_STATUSES = {429, 502, 503, 504}
_MAX_RETRY_AFTER_SECONDS = 60
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "100.64.0.0/10",          # CGNAT, not covered by is_private
    "192.0.0.0/24", "198.18.0.0/15",
)]


def _blocked_address(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified
            or any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version))


def check_target(url: str, *, mode: str = "EXTERNAL", allow_private: bool | None = None,
                 resolver: Callable[[str], list[str]] | None = None) -> None:
    """Raise `ConnectorError("CONFIG")` if `url` may not be reached from this server."""
    allow = settings.integrations_allow_private_targets if allow_private is None else allow_private
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConnectorError("CONFIG", "the URL must start with http:// or https:// and name a host")
    if allow or mode == "BUNDLED":
        return
    host = parts.hostname
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            raw = (resolver or _resolve)(host)
        except OSError:
            raise ConnectorError("NETWORK", f"cannot resolve {host}") from None
        addrs = [ipaddress.ip_address(a) for a in raw]
    if not addrs or any(_blocked_address(a) for a in addrs):
        raise ConnectorError(
            "CONFIG", f"{host} resolves to a private, loopback or link-local address, which this "
                      "server is configured not to reach (INTEGRATIONS_ALLOW_PRIVATE_TARGETS=false)")


def _resolve(host: str) -> list[str]:
    return sorted({info[4][0].split("%")[0] for info in socket.getaddrinfo(host, None)})


def tls_verify(verify_tls: bool, ca_pem: str | None) -> bool | ssl.SSLContext:
    if not verify_tls:
        return False
    if ca_pem and ca_pem.strip():
        ctx = ssl.create_default_context()
        try:
            ctx.load_verify_locations(cadata=ca_pem)
        except (ssl.SSLError, ValueError):
            raise ConnectorError("TLS", "the custom CA certificate is not valid PEM") from None
        return ctx
    return True


def _path_of(url: str) -> str:
    return urlsplit(url).path or "/"


def parse_link_header(value: str | None) -> dict[str, str]:
    """RFC 8288 `Link` → {rel: url}."""
    out: dict[str, str] = {}
    for part in (value or "").split(","):
        section = part.strip().split(";")
        if len(section) < 2:
            continue
        url = section[0].strip().lstrip("<").rstrip(">")
        for param in section[1:]:
            k, _, v = param.strip().partition("=")
            if k.strip() == "rel":
                for rel in v.strip().strip('"').split():
                    out[rel] = url
    return out


class IntegrationHttp:
    def __init__(self, base_url: str | None, *, mode: str = "EXTERNAL", verify_tls: bool = True,
                 ca_pem: str | None = None, headers: dict | None = None,
                 timeout: float | None = None, retries: int = 3, backoff: float = 1.0,
                 transport: httpx.BaseTransport | None = None,
                 sleep: Callable[[float], None] = time.sleep,
                 allow_private: bool | None = None,
                 resolver: Callable[[str], list[str]] | None = None):
        self.base_url = (base_url or "").rstrip("/")
        self.mode = mode
        self.retries, self.backoff, self._sleep = retries, backoff, sleep
        self._allow_private, self._resolver = allow_private, resolver
        self.requests_made = 0
        if self.base_url:
            check_target(self.base_url, mode=mode, allow_private=allow_private, resolver=resolver)
        self._client = httpx.Client(
            timeout=timeout or settings.integrations_http_timeout_seconds,
            verify=tls_verify(verify_tls, ca_pem) if transport is None else True,
            headers=headers or {}, follow_redirects=False, transport=transport)
        # Mutable: a connector sets its auth header once it has (or has minted) a token.
        self.headers = self._client.headers

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def url(self, path_or_url: str) -> str:
        if path_or_url.startswith(("http://", "https://")):
            return path_or_url
        return urljoin(self.base_url + "/", path_or_url.lstrip("/"))

    def request(self, method: str, path_or_url: str, *, ok: tuple[int, ...] = (),
                **kwargs: Any) -> httpx.Response:
        """Send with retries. Returns any 2xx, and any status listed in `ok` (e.g. 404 for
        "branch not protected"); everything else raises a classified `ConnectorError`."""
        url = self.url(path_or_url)
        check_target(url, mode=self.mode, allow_private=self._allow_private,
                     resolver=self._resolver)
        endpoint = _path_of(url)
        attempt = 0
        while True:
            attempt += 1
            try:
                self.requests_made += 1
                resp = self._client.request(method, url, **kwargs)
            except httpx.TimeoutException:
                if attempt <= self.retries:
                    self._sleep(self.backoff * 2 ** (attempt - 1))
                    continue
                raise ConnectorError("TIMEOUT", f"timed out calling {endpoint}",
                                     endpoint=endpoint) from None
            except httpx.ConnectError as e:
                if _is_tls_error(e):
                    raise ConnectorError(
                        "TLS", f"TLS verification failed for {urlsplit(url).hostname} — add its CA "
                               "certificate, or turn off verification", endpoint=endpoint) from None
                if attempt <= self.retries:
                    self._sleep(self.backoff * 2 ** (attempt - 1))
                    continue
                raise ConnectorError("NETWORK", f"cannot connect to {urlsplit(url).hostname}",
                                     endpoint=endpoint) from None
            except httpx.HTTPError as e:
                raise ConnectorError("NETWORK", f"{e.__class__.__name__} calling {endpoint}",
                                     endpoint=endpoint) from None

            limited = _is_rate_limited(resp)
            if (resp.status_code in _RETRY_STATUSES or limited) and attempt <= self.retries:
                wait = _retry_after(resp)
                if wait is None:
                    wait = _until_reset(resp) if limited else self.backoff * 2 ** (attempt - 1)
                if wait is not None and wait <= _MAX_RETRY_AFTER_SECONDS:
                    self._sleep(wait)
                    continue
            if resp.is_success:
                return resp
            err = classify(resp, endpoint)
            # A rate limit is never an "expected" status, even where the caller tolerates a 403.
            if resp.status_code in ok and err.kind != "RATE_LIMIT":
                return resp
            raise err

    def get(self, path_or_url: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", path_or_url, **kwargs)

    def get_json(self, path_or_url: str, **kwargs: Any) -> Any:
        return parse_json(self.get(path_or_url, **kwargs))

    def paginate(self, path_or_url: str, *, params: dict | None = None,
                 max_pages: int = 200) -> Iterator[Any]:
        """Follow `Link: rel="next"`, yielding each item of each JSON-array page. The next URL
        must stay on the base URL's host, so a page cannot steer us somewhere else."""
        url, first, pages = self.url(path_or_url), True, 0
        host = urlsplit(self.base_url or url).netloc
        while url and pages < max_pages:
            resp = self.get(url, params=params if first else None)
            first, pages = False, pages + 1
            data = parse_json(resp)
            if not isinstance(data, list):
                raise ConnectorError("PARSE", f"expected a list from {_path_of(url)}",
                                     endpoint=_path_of(url))
            yield from data
            nxt = parse_link_header(resp.headers.get("link")).get("next")
            if nxt and urlsplit(nxt).netloc not in ("", host):
                raise ConnectorError("PARSE", "pagination pointed at a different host",
                                     endpoint=_path_of(url))
            url = self.url(nxt) if nxt else None


def _is_tls_error(e: Exception) -> bool:
    seen, cur = 0, e
    while cur is not None and seen < 6:
        if isinstance(cur, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in str(cur) \
                or "SSL" in cur.__class__.__name__:
            return True
        cur, seen = cur.__cause__ or cur.__context__, seen + 1
    return False


def _is_rate_limited(resp: httpx.Response) -> bool:
    return resp.status_code == 403 and (resp.headers.get("x-ratelimit-remaining") == "0"
                                        or bool(resp.headers.get("retry-after")))


def _until_reset(resp: httpx.Response) -> float | None:
    reset = resp.headers.get("x-ratelimit-reset")
    if not (reset and reset.isdigit()):
        return None
    return max(0.0, int(reset) - time.time())


def _retry_after(resp: httpx.Response) -> float | None:
    value = resp.headers.get("retry-after")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None


def parse_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        path = _path_of(str(resp.request.url)) if resp.request else None
        raise ConnectorError("PARSE", f"the response from {path} was not JSON",
                             http_status=resp.status_code, endpoint=path) from None


def classify(resp: httpx.Response, endpoint: str) -> ConnectorError:
    """Map an HTTP failure to an error kind. A 403 with an exhausted rate limit is a rate limit
    (GitHub's primary limit answers 403, not 429)."""
    status = resp.status_code
    if status == 429 or _is_rate_limited(resp):
        reset = resp.headers.get("x-ratelimit-reset")
        when = ""
        if reset and reset.isdigit():
            when = " until " + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(reset)))
        return ConnectorError("RATE_LIMIT", f"rate limited{when} on {endpoint}",
                              http_status=status, endpoint=endpoint)
    if status == 401:
        return ConnectorError("AUTH", "the credentials were rejected (401) — check the token",
                              http_status=status, endpoint=endpoint)
    if status == 403:
        return ConnectorError("AUTH", f"the credentials lack permission for {endpoint} (403)",
                              http_status=status, endpoint=endpoint)
    return ConnectorError("HTTP", f"{endpoint} answered HTTP {status}",
                          http_status=status, endpoint=endpoint)
