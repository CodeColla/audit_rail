#!/usr/bin/env python3
"""AuditRail agent package builder (#56). Internal only: its port is never published.

    GET  /healthz                 liveness, and whether the builder is paired
    POST /v1/pair                 accepted ONCE: returns the token every other call needs
    GET  /v1/ca.pem               the internal CA agents trust
    POST /v1/server-cert          {hostnames, ips} → a new gateway certificate from that CA
    POST /v1/packages             {type, fleet_url, enroll_secret, label, ca_mode, ca_pem}
                                  → build, return meta
    GET  /v1/packages/{id}        the built package

State lives in volumes: /pki (the CA, its key and the pairing token's hash — back it up; losing
it means every agent must be reinstalled), /gateway-tls (the certificate the gateway serves,
mounted read-only there, so the gateway never sees the CA key), /builds (finished packages,
kept a day) and /tuf (the local update repository tuf_mirror.py signs).

Every package is built with `--disable-updates` against the local repository on 127.0.0.1, so
neither the build nor an installed agent ever calls a public server.

What a package trusts (`ca_mode`, #96):
    INTERNAL  this builder's CA (--fleet-certificate /pki/ca.pem): the 8443 gateway's certificate.
    SYSTEM    no --fleet-certificate: the agent uses the CA bundle shipped inside the package (not
              the operating system's store), which trusts the site's public certificate on 443.
    CUSTOM    `ca_pem`, a company CA the site's certificate comes from, baked in instead.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tuf_mirror import Repo  # noqa: E402

PKI = Path(os.environ.get("BUILDER_PKI_DIR", "/pki"))
GATEWAY_TLS = Path(os.environ.get("BUILDER_GATEWAY_TLS_DIR", "/gateway-tls"))
BUILDS = Path(os.environ.get("BUILDER_BUILDS_DIR", "/builds"))
TUF_STATE = Path(os.environ.get("BUILDER_TUF_DIR", "/tuf"))
TARGETS = Path(os.environ.get("BUILDER_TARGETS_DIR", "/opt/auditrail/targets"))
LISTEN = os.environ.get("BUILDER_LISTEN", "0.0.0.0:8090")
TUF_PORT = int(os.environ.get("BUILDER_TUF_PORT", "8081"))
BUILD_TIMEOUT = int(os.environ.get("BUILDER_BUILD_TIMEOUT_SECONDS", "900"))
KEEP_HOURS = int(os.environ.get("BUILDER_KEEP_HOURS", "24"))
CA_DAYS = int(os.environ.get("AGENT_CA_DAYS", "3650"))
CERT_DAYS = int(os.environ.get("AGENT_CERT_DAYS", "825"))
FLEETCTL = os.environ.get("FLEETCTL", "fleetctl")

TYPES = {"deb": ("linux", "linux"), "rpm": ("linux", "linux"),
         "msi": ("windows", "windows"), "pkg": ("macos", "macos-app")}
_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_URL_RE = re.compile(r"^https://[A-Za-z0-9.\-]+(?::\d{1,5})?$|^https://\[[0-9A-Fa-f:.]+\](?::\d{1,5})?$")
_SECRET_RE = re.compile(r"^[A-Za-z0-9_\-]{16,128}$")
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_BODY = 64 * 1024
CA_MODES = ("INTERNAL", "SYSTEM", "CUSTOM")
MAX_CA_PEM = 32 * 1024
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----")

BUILD_LOCK = threading.Lock()   # one build at a time: an MSI build alone takes ~1 GB
PKI_LOCK = threading.Lock()
REPO = Repo(TARGETS, TUF_STATE)


def log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} builder: {msg}", flush=True)


class Fail(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# ── PKI ────────────────────────────────────────────────────────────────────────────────

def _openssl(*args: str, cwd: Path | None = None) -> str:
    r = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise Fail(500, f"openssl {args[0]} failed: {r.stderr.strip()[:300]}")
    return r.stdout


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def ensure_ca() -> None:
    PKI.mkdir(parents=True, exist_ok=True)
    os.chmod(PKI, 0o700)
    if (PKI / "ca.pem").exists() and (PKI / "ca.key").exists():
        return
    with tempfile.TemporaryDirectory(dir=PKI) as tmp:
        _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", str(CA_DAYS), "-sha256",
                 "-subj", "/O=AuditRail/CN=AuditRail Agent CA",
                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=Path(tmp))
        _write_private(PKI / "ca.key", (Path(tmp) / "ca.key").read_bytes())
        (PKI / "ca.pem").write_bytes((Path(tmp) / "ca.pem").read_bytes())
    log("created the internal agent CA")


def issue_server_cert(hostnames: list[str], ips: list[str]) -> dict:
    if not hostnames and not ips:
        raise Fail(400, "give at least one LAN hostname or IP address")
    sans = [f"DNS:{h}" for h in hostnames] + [f"IP:{i}" for i in ips]
    with PKI_LOCK, tempfile.TemporaryDirectory(dir=PKI) as tmp:
        t = Path(tmp)
        (t / "ext.cnf").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage=serverAuth\nsubjectAltName={','.join(sans)}\n")
        _openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
                 "-subj", f"/O=AuditRail/CN={(hostnames or ips)[0]}", cwd=t)
        _openssl("x509", "-req", "-in", "leaf.csr", "-CA", str(PKI / "ca.pem"),
                 "-CAkey", str(PKI / "ca.key"), "-set_serial", "0x" + secrets.token_hex(16),
                 "-days", str(CERT_DAYS), "-sha256", "-extfile", "ext.cnf", "-out", "leaf.crt", cwd=t)
        not_after = _openssl("x509", "-in", "leaf.crt", "-noout", "-enddate", cwd=t).strip()
        fp = _openssl("x509", "-in", "leaf.crt", "-noout", "-fingerprint", "-sha256", cwd=t)
        GATEWAY_TLS.mkdir(parents=True, exist_ok=True)
        _write_private(GATEWAY_TLS / "gateway.key", (t / "leaf.key").read_bytes())
        # Key first, certificate second: the gateway reloads when the certificate changes, so
        # by then the matching key is already in place.
        chain = (t / "leaf.crt").read_bytes() + (PKI / "ca.pem").read_bytes()
        tmp_crt = GATEWAY_TLS / "gateway.crt.tmp"
        tmp_crt.write_bytes(chain)
        os.replace(tmp_crt, GATEWAY_TLS / "gateway.crt")
    end = not_after.partition("=")[2]
    log(f"issued a gateway certificate for {', '.join(hostnames + ips)} (until {end})")
    return {"hostnames": hostnames, "ips": ips, "not_after": _gmt_to_iso(end),
            "fingerprint_sha256": fp.partition("=")[2].strip().replace(":", "").lower()}


def _gmt_to_iso(text: str) -> str | None:
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.strptime(text.strip(), "%b %d %H:%M:%S %Y %Z"))
    except ValueError:
        return None


def ensure_gateway_cert() -> None:
    # The gateway cannot start without a certificate; until an admin enables the bundled Fleet
    # with the real LAN name, it serves this placeholder and agents cannot be enrolled yet.
    if not (GATEWAY_TLS / "gateway.crt").exists():
        issue_server_cert(["localhost"], ["127.0.0.1"])


# ── pairing ────────────────────────────────────────────────────────────────────────────

def _pair_file() -> Path:
    return PKI / "pairing.sha256"


def pair() -> str:
    token = secrets.token_urlsafe(32)
    try:
        fd = os.open(_pair_file(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise Fail(409, "already paired") from None
    with os.fdopen(fd, "w") as f:
        f.write(hashlib.sha256(token.encode()).hexdigest())
    log("paired with AuditRail")
    return token


def authorised(header: str | None) -> bool:
    if not header or not header.startswith("Bearer ") or not _pair_file().exists():
        return False
    want = _pair_file().read_text().strip()
    got = hashlib.sha256(header[7:].strip().encode()).hexdigest()
    return hmac.compare_digest(want, got)


# ── packages ───────────────────────────────────────────────────────────────────────────

def _prune() -> None:
    cutoff = time.time() - KEEP_HOURS * 3600
    for p in BUILDS.glob("*"):
        try:
            if p.stat().st_mtime < cutoff:
                shutil.rmtree(p) if p.is_dir() else p.unlink()
        except OSError:
            pass


def ca_bundle(pem: str) -> bytes:
    """A posted CUSTOM CA: one or more PEM certificates and nothing else, each a CA
    (basicConstraints CA:TRUE). Returned re-encoded, so only what was parsed gets baked in."""
    if not isinstance(pem, str) or not pem.strip():
        raise Fail(400, "ca_pem is required for ca_mode CUSTOM")
    if len(pem.encode("utf-8")) > MAX_CA_PEM:
        raise Fail(400, "ca_pem is larger than 32 KB")
    blocks = _PEM_CERT_RE.findall(pem)
    if not blocks or _PEM_CERT_RE.sub("", pem).strip():
        # Anything besides certificates (a private key above all) must never reach a package.
        raise Fail(400, "ca_pem must contain only PEM certificates")
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    out = b""
    for block in blocks:
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
            ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except (ValueError, x509.ExtensionNotFound):
            raise Fail(400, "ca_pem holds a certificate that is not a CA (needs CA:TRUE)") from None
        if not ca:
            raise Fail(400, "ca_pem holds a certificate that is not a CA (needs CA:TRUE)")
        out += cert.public_bytes(serialization.Encoding.PEM)
    return out


def package_cmd(ptype: str, fleet_url: str, secret: str, certificate: Path | None,
                out_name: str) -> list[str]:
    cmd = [FLEETCTL, "package", "--type", ptype, "--fleet-url", fleet_url,
           "--enroll-secret", secret]
    if certificate is not None:
        cmd += ["--fleet-certificate", str(certificate)]
    return cmd + ["--disable-updates", "--update-url", f"http://127.0.0.1:{TUF_PORT}",
                  "--update-roots", REPO.roots(), "--native-tooling", "--disable-open-folder",
                  "--outfile", out_name]


def build(body: dict) -> dict:
    ptype = str(body.get("type") or "").lower()
    fleet_url = str(body.get("fleet_url") or "")
    secret = str(body.get("enroll_secret") or "")
    ca_mode = str(body.get("ca_mode") or "INTERNAL").upper()
    if ptype not in TYPES:
        raise Fail(400, "type must be one of deb, rpm, msi, pkg")
    if not _URL_RE.match(fleet_url):
        raise Fail(400, "fleet_url must be https://<host>[:port], with no path")
    if not _SECRET_RE.match(secret):
        raise Fail(400, "enroll_secret is malformed")
    if ca_mode not in CA_MODES:
        raise Fail(400, "ca_mode must be one of INTERNAL, SYSTEM, CUSTOM")
    custom = ca_bundle(body.get("ca_pem")) if ca_mode == "CUSTOM" else None
    orbit_platform, osq_platform = TYPES[ptype]
    BUILDS.mkdir(parents=True, exist_ok=True)
    pid = secrets.token_hex(16)
    work = BUILDS / f"work-{pid}"
    work.mkdir()
    out_name = f"auditrail-agent.{ptype}"
    certificate = {"INTERNAL": PKI / "ca.pem", "SYSTEM": None}.get(ca_mode, work / "custom-ca.pem")
    if custom is not None:
        certificate.write_bytes(custom)
    with BUILD_LOCK:
        _prune()
        REPO.ensure()
        cmd = package_cmd(ptype, fleet_url, secret, certificate, out_name)
        env = {**os.environ, "HOME": str(work), "USER": os.environ.get("USER", "builder"),
               "FLEETCTL_NATIVE_TOOLING": "1"}
        started = time.monotonic()
        try:
            r = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True,
                               timeout=BUILD_TIMEOUT)
        except subprocess.TimeoutExpired:
            shutil.rmtree(work, ignore_errors=True)
            raise Fail(504, f"the {ptype} build took longer than {BUILD_TIMEOUT}s") from None
        if r.returncode != 0:
            shutil.rmtree(work, ignore_errors=True)
            tail = (r.stderr or r.stdout).replace(secret, "***").strip()[-600:]
            log(f"{ptype} build failed: {tail}")
            raise Fail(500, f"fleetctl package failed: {tail}")
        # fleetctl nests --outfile under its build directory, so look for it.
        found = sorted(work.rglob(out_name))
        if not found:
            shutil.rmtree(work, ignore_errors=True)
            raise Fail(500, "fleetctl reported success but wrote no package")
        dest = BUILDS / f"{pid}.{ptype}"
        shutil.move(str(found[0]), dest)
        shutil.rmtree(work, ignore_errors=True)
    data_sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    versions = REPO.versions()
    meta = {"id": pid, "type": ptype, "sha256": data_sha, "size": dest.stat().st_size,
            "orbit_version": versions.get("orbit", {}).get(orbit_platform),
            "osquery_version": versions.get("osqueryd", {}).get(osq_platform),
            "label": str(body.get("label") or "")[:120], "ca_mode": ca_mode,
            "seconds": round(time.monotonic() - started, 1)}
    (BUILDS / f"{pid}.json").write_text(json.dumps(meta))
    log(f"built {dest.name} ({meta['size'] // 1024} KiB in {meta['seconds']}s)")
    return meta


def package_path(pid: str) -> Path:
    if not _ID_RE.match(pid):
        raise Fail(404, "no such package")
    meta = BUILDS / f"{pid}.json"
    if not meta.exists():
        raise Fail(404, "no such package")
    path = BUILDS / f"{pid}.{json.loads(meta.read_text())['type']}"
    if not path.exists():
        raise Fail(404, "no such package")
    return path


# ── HTTP ───────────────────────────────────────────────────────────────────────────────

def _split_sans(body: dict) -> tuple[list[str], list[str]]:
    hosts, ips = [], []
    for h in body.get("hostnames") or []:
        h = str(h).strip().lower().rstrip(".")
        if not _HOST_RE.match(h):
            raise Fail(400, f"not a hostname: {h[:80]}")
        hosts.append(h)
    for i in body.get("ips") or []:
        try:
            ips.append(str(ipaddress.ip_address(str(i).strip())))
        except ValueError:
            raise Fail(400, f"not an IP address: {str(i)[:80]}") from None
    if len(hosts) + len(ips) > 20:
        raise Fail(400, "at most 20 names")
    return sorted(set(hosts)), sorted(set(ips))


class Handler(BaseHTTPRequestHandler):
    server_version = "auditrail-agent-builder"
    sys_version = ""

    def log_message(self, fmt, *args):  # noqa: D401 — one line per request, no bodies
        log(f"{self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}")

    def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode())

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise Fail(413, "request too large")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            raise Fail(400, "body must be JSON") from None
        if not isinstance(body, dict):
            raise Fail(400, "body must be a JSON object")
        return body

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?")[0]
        try:
            if method == "GET" and path == "/healthz":
                return self._json(200, {"ok": True, "paired": _pair_file().exists()})
            if method == "POST" and path == "/v1/pair":
                return self._json(200, {"token": pair()})
            if not authorised(self.headers.get("Authorization")):
                raise Fail(401, "unauthorised")
            if method == "GET" and path == "/v1/ca.pem":
                return self._send(200, (PKI / "ca.pem").read_bytes(), "application/x-pem-file")
            if method == "POST" and path == "/v1/server-cert":
                return self._json(200, issue_server_cert(*_split_sans(self._body())))
            if method == "POST" and path == "/v1/packages":
                return self._json(200, build(self._body()))
            if method == "GET" and path.startswith("/v1/packages/"):
                p = package_path(path.rsplit("/", 1)[1])
                return self._send(200, p.read_bytes(), "application/octet-stream")
            raise Fail(404, "not found")
        except Fail as e:
            self._json(e.status, {"error": e.message})
        except Exception as e:  # noqa: BLE001 — never kill the server thread
            log(f"{method} {path} crashed: {e!r}")
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

    def do_GET(self):  # noqa: N802
        self._dispatch("GET")

    def do_POST(self):  # noqa: N802
        self._dispatch("POST")


def main() -> int:
    ensure_ca()
    ensure_gateway_cert()
    REPO.ensure()
    REPO.serve(TUF_PORT)
    host, _, port = LISTEN.rpartition(":")
    httpd = ThreadingHTTPServer((host or "0.0.0.0", int(port)), Handler)
    log(f"listening on {LISTEN}; local update repository on 127.0.0.1:{TUF_PORT}; "
        f"paired={_pair_file().exists()}")
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
