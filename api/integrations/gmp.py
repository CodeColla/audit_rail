"""A minimal Greenbone Management Protocol (GMP) client: XML commands over a TLS socket (#70).

In-house on purpose: `python-gvm` is GPL-3.0. Only what the OpenVAS connector needs —
`get_version`, `authenticate`, `get_tasks`, `get_reports` — over gvmd's TCP listener (default
9390; Greenbone Community containers expose only a Unix socket until TCP is enabled).

Same discipline as `http.py`:
- **SSRF guard** before the socket opens. With `INTEGRATIONS_ALLOW_PRIVATE_TARGETS=false` the
  host is resolved once, every address is vetted, and the socket connects to a vetted address
  (not a second lookup a rebinding DNS server could answer differently). The certificate is
  still checked against the name the admin typed.
- **TLS**: verified by default, an optional custom CA PEM, `verify_tls=False` only by opt-in.
- **Bounded**: socket timeouts, an overall deadline per command and a response size cap;
  responses parsed with the same hardened `lxml` settings as uploaded reports.

GMP has no length framing: a response is complete when its root element closes, so bytes are
fed to an incremental parser until it does.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from typing import Callable
from xml.sax.saxutils import escape, quoteattr

from lxml import etree

from api.core.config import settings
from api.integrations.base import ConnectorError
from api.integrations.http import check_target, tls_verify
from api.integrations.vuln_bridge import MAX_XML_BYTES, reject_declarations

DEFAULT_PORT = 9390
#: XML report format, built into every gvmd.
XML_REPORT_FORMAT = "a994b278-1f62-11e1-96ac-406186ea4fc5"
_CHUNK = 64 * 1024


def _target_url(host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"https://{h}:{port}"


def _ok(status: str | None) -> bool:
    return bool(status) and status.startswith("2")


class GmpClient:
    def __init__(self, host: str, port: int = DEFAULT_PORT, *, mode: str = "EXTERNAL",
                 verify_tls: bool = True, ca_pem: str | None = None,
                 timeout: float | None = None, max_bytes: int = MAX_XML_BYTES,
                 allow_private: bool | None = None,
                 resolver: Callable[[str], list[str]] | None = None):
        host = (host or "").strip()
        if not host or any(c in host for c in "/?#@ ") or host.startswith(("http:", "https:")):
            raise ConnectorError("CONFIG", "the GMP host must be a host name or IP address, "
                                           "without a scheme or path")
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise ConnectorError("CONFIG", "the GMP port must be a number") from None
        if not 0 < port <= 65535:
            raise ConnectorError("CONFIG", "the GMP port must be between 1 and 65535")
        self.host, self.port = host.strip("[]"), port
        self.timeout = timeout or settings.integrations_http_timeout_seconds
        self.max_bytes = max_bytes
        self._ssl = self._context(verify_tls, ca_pem)
        self._addresses: list[str] = []

        def _capture(name: str) -> list[str]:
            found = (resolver or _resolve)(name)
            self._addresses = list(found)
            return found

        check_target(_target_url(self.host, port), mode=mode, allow_private=allow_private,
                     resolver=_capture)
        self._sock: ssl.SSLSocket | None = None
        self.authenticated = False

    @staticmethod
    def _context(verify_tls: bool, ca_pem: str | None) -> ssl.SSLContext:
        verify = tls_verify(verify_tls, ca_pem)
        if verify is False:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if isinstance(verify, ssl.SSLContext):
            return verify
        return ssl.create_default_context()

    # ── connection ──────────────────────────────────────────────────────────────────────

    def connect(self) -> None:
        if self._sock is not None:
            return
        target = self._addresses[0] if self._addresses else self.host
        try:
            raw = socket.create_connection((target, self.port), timeout=self.timeout)
        except socket.timeout:
            raise ConnectorError("TIMEOUT", f"timed out connecting to {self.host}:{self.port}") from None
        except OSError:
            raise ConnectorError("NETWORK", f"cannot connect to {self.host}:{self.port} — is gvmd "
                                            "listening on TCP?") from None
        try:
            raw.settimeout(self.timeout)
            self._sock = self._ssl.wrap_socket(raw, server_hostname=self.host)
        except ssl.SSLCertVerificationError:
            raw.close()
            raise ConnectorError("TLS", f"TLS verification failed for {self.host} — add its CA "
                                        "certificate, or turn off verification") from None
        except ssl.SSLError:
            raw.close()
            raise ConnectorError("TLS", f"the TLS handshake with {self.host} failed") from None
        except socket.timeout:
            raw.close()
            raise ConnectorError("TIMEOUT", f"timed out during the TLS handshake with {self.host}") from None
        except OSError:
            raw.close()
            raise ConnectorError("NETWORK", f"the connection to {self.host} was closed during "
                                            "the TLS handshake") from None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
                self.authenticated = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ── one command ─────────────────────────────────────────────────────────────────────

    def _read_response(self, command: str, deadline: float) -> etree._Element:
        parser = etree.XMLPullParser(events=("start", "end"), resolve_entities=False,
                                     no_network=True, load_dtd=False, dtd_validation=False,
                                     huge_tree=False, remove_comments=True, remove_pis=True)
        depth, received, head = 0, 0, b""
        while True:
            if time.monotonic() > deadline:
                raise ConnectorError("TIMEOUT", f"timed out waiting for the {command} response")
            try:
                chunk = self._sock.recv(_CHUNK)
            except socket.timeout:
                raise ConnectorError("TIMEOUT", f"timed out waiting for the {command} response") from None
            except ssl.SSLError:
                raise ConnectorError("TLS", f"TLS error while reading the {command} response") from None
            except OSError:
                raise ConnectorError("NETWORK", f"the connection dropped during {command}") from None
            if not chunk:
                raise ConnectorError("NETWORK", f"gvmd closed the connection during {command}")
            received += len(chunk)
            if received > self.max_bytes:
                raise ConnectorError("PARSE", f"the {command} response is larger than "
                                              f"{self.max_bytes // (1024 * 1024)} MB")
            if len(head) < 4096:
                head += chunk[: 4096 - len(head)]
                reject_declarations(head, f"{command} response")
            try:
                parser.feed(chunk)
                for event, _el in parser.read_events():
                    depth += 1 if event == "start" else -1
                    if depth == 0 and event == "end":
                        root = parser.close()
                        info = root.getroottree().docinfo
                        if info.doctype or info.internalDTD is not None:
                            raise ConnectorError("PARSE", f"the {command} response declares a DTD")
                        return root
            except etree.XMLSyntaxError:
                raise ConnectorError("PARSE", f"the {command} response is not well-formed XML") from None

    def command(self, xml: str, *, timeout: float | None = None) -> etree._Element:
        self.connect()
        m = re.match(r"\s*<\s*([A-Za-z_]+)", xml)
        name = m.group(1) if m else "command"
        deadline = time.monotonic() + (timeout or max(self.timeout, 30.0))
        try:
            self._sock.sendall(xml.encode("utf-8"))
        except socket.timeout:
            raise ConnectorError("TIMEOUT", f"timed out sending {name}") from None
        except OSError:
            raise ConnectorError("NETWORK", f"the connection dropped while sending {name}") from None
        try:
            root = self._read_response(name, deadline)
        except ConnectorError:
            # The stream is now mid-response; nothing after this could be parsed reliably.
            self.close()
            raise
        status = root.get("status")
        if not _ok(status):
            text = (root.get("status_text") or "").strip()[:200]
            code = int(status) if status and status.isdigit() else None
            if code in (400, 401, 403) and (name == "authenticate" or "auth" in text.lower()
                                            or "permission" in text.lower()):
                raise ConnectorError("AUTH", f"gvmd refused {name}: {text or status}",
                                     http_status=code, endpoint=name)
            raise ConnectorError("HTTP", f"gvmd answered {name} with status {status}: {text}",
                                 http_status=code, endpoint=name)
        return root

    # ── GMP commands ────────────────────────────────────────────────────────────────────

    def get_version(self) -> str:
        root = self.command("<get_version/>")
        version = (root.findtext("version") or "").strip()
        if not version:
            raise ConnectorError("PARSE", "gvmd did not report a GMP version", endpoint="get_version")
        return version

    def authenticate(self, username: str, password: str) -> dict:
        if not username or not password:
            raise ConnectorError("CONFIG", "the GMP username and password are required")
        xml = ("<authenticate><credentials><username>" + escape(username) + "</username>"
               "<password>" + escape(password) + "</password></credentials></authenticate>")
        root = self.command(xml)
        self.authenticated = True
        return {"role": (root.findtext("role") or "").strip() or None,
                "timezone": (root.findtext("timezone") or "").strip() or None}

    def get_tasks(self, *, rows: int = 200) -> list[dict]:
        root = self.command(f"<get_tasks details=\"0\" filter={quoteattr(f'rows={int(rows)} sort-reverse=modified')}/>")
        out = []
        for task in root.findall("task"):
            last = task.find("./last_report/report")
            target = task.find("target")
            out.append({
                "id": task.get("id"),
                "name": (task.findtext("name") or "").strip(),
                "status": (task.findtext("status") or "").strip(),
                "target": (target.findtext("name") or "").strip() if target is not None else None,
                "last_report_id": last.get("id") if last is not None else None,
                "last_report_time": ((last.findtext("scan_end") or last.findtext("timestamp") or "")
                                     .strip() or None) if last is not None else None,
            })
        return [t for t in out if t["id"]]

    def get_reports(self, *, report_id: str | None = None, task_id: str | None = None,
                    rows: int = 20, timeout: float | None = None) -> etree._Element:
        """The XML report format, every result (no pagination), overrides not applied, so the
        severities are the scanner's own."""
        filt = "apply_overrides=0 min_qod=70 levels=chmlg rows=-1 first=1"
        attrs = [f"format_id={quoteattr(XML_REPORT_FORMAT)}", "details=\"1\"",
                 "ignore_pagination=\"1\""]
        if report_id:
            attrs.insert(0, f"report_id={quoteattr(report_id)}")
        else:
            if task_id:
                filt = f"task_id={task_id} " + filt
            filt += f" sort-reverse=date report_rows={int(rows)}"
        attrs.append(f"filter={quoteattr(filt)}")
        return self.command(f"<get_reports {' '.join(attrs)}/>", timeout=timeout or 300.0)


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise OSError(str(e)) from None
    seen: list[str] = []
    for info in infos:
        addr = info[4][0].split("%")[0]
        if addr not in seen:
            seen.append(addr)
    return seen
