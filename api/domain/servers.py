"""Server inventory and the offline auditrail-agent (#56).

Four jobs, all called from api/routers/servers.py and api/routers/agent_public.py:

  1. **Bundled Fleet gate.** Offered only when the agent profile is wired in (FLEET_INTERNAL_URL
     and AGENT_BUILDER_URL) and only to the one organisation the install is bound to.
  2. **Pairing** (`enable_bundled`): builder `/v1/pair` once → gateway server cert → Fleet
     `/api/v1/setup` (analytics off) → an API-only user → an enrol secret → the query packs.
     Every credential is generated here and stored encrypted on the connector row as soon as
     it exists, so a pairing interrupted half way resumes instead of locking Fleet out.
  3. **Enrolment packages** (`build_enrollment`): the builder runs
     `fleetctl package --disable-updates` against its local TUF mirror; the bytes land in the
     vault as purpose AGENT_PACKAGE, the only purpose the public installer route will serve.
     Since #96 a package reaches Fleet one of two ways (`transport`): MAIN_SITE, the site's own
     443 and the API's agent relay, trusting the agent's bundled CA store or an uploaded company
     CA; or AGENT_PORT, the dedicated 8443 gateway, trusting AuditRail's internal CA.
  4. **LAN installers**: install.sh / install.ps1 that fetch ONLY from this AuditRail, over
     TLS pinned to its key, and verify the package's SHA-256 before installing it.

HTTP to Fleet and the builder never runs inside a database transaction.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
import socket
import ssl
import uuid
from urllib.parse import urlsplit

from sqlalchemy import func, insert, or_, select, update

from api.core import activity, storage
from api.core.config import settings
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import now_iso
from api.domain import host_kinds
from api.integrations import crypto
from api.integrations import engine as sync_engine
from api.integrations.base import ConnectorError
from api.integrations.http import IntegrationHttp

FLEET_TYPE = "fleet"
BUNDLED_NAME = "Bundled Fleet"
#: The bundled Fleet's sync interval (#97). db/migrations/97-servers-polish.sql moves existing
#: bundled connectors still on the old 1440 to this; an external Fleet keeps the type's default.
BUNDLED_SYNC_MINUTES = 15
OS_LABEL = {"DEB": "Ubuntu / Debian (.deb)", "RPM": "RHEL / Rocky / Alma (.rpm)",
            "MSI": "Windows (.msi)", "PKG": "macOS (.pkg)"}
OS_EXT = {"DEB": "deb", "RPM": "rpm", "MSI": "msi", "PKG": "pkg"}
#: A BUILDING row older than this belongs to a process that died mid-build.
BUILD_STALE_MINUTES = 120
_ADMIN_EMAIL = "auditrail-setup@auditrail.internal"
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


class BundledError(Exception):
    """A pairing or build step failed. `message` is safe to show an administrator."""

    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.message, self.status = message, status


# ── settings and the single-organisation gate ──────────────────────────────────────────

def bundled_configured() -> bool:
    return bool(settings.fleet_internal_url.strip() and settings.agent_builder_url.strip())


def _tenant_ids() -> list[str]:
    with engine.connect() as conn:
        return list(conn.execute(select(t("tenants").c.id).order_by(t("tenants").c.id)).scalars())


def _has_bundled(tenant_id: str) -> bool:
    c = t("connectors")
    with tenant_scope(tenant_id), engine.connect() as conn:
        return conn.execute(select(c.c.id).where(
            c.c.tenant_id == tenant_id, c.c.connector_type == FLEET_TYPE, c.c.mode == "BUNDLED",
            c.c.status != "DISCONNECTED")).first() is not None


def bound_tenant_id() -> str | None:
    """The organisation the bundled Fleet belongs to: AGENT_BOUND_TENANT_ID (a tenant id or
    slug), else the only organisation, else whichever one already enabled it. None =
    undecided, so nobody gets it until an operator sets AGENT_BOUND_TENANT_ID (free Fleet
    cannot separate tenants)."""
    pinned = settings.agent_bound_tenant_id.strip()
    if pinned:
        tn = t("tenants")
        with engine.connect() as conn:
            found = conn.execute(select(tn.c.id).where(
                or_(tn.c.id == pinned, tn.c.slug == pinned))).scalar()
        # An unknown value still pins: it must never fall back to "the only tenant".
        return found or pinned
    ids = _tenant_ids()
    if len(ids) == 1:
        return ids[0]
    # tenants is not RLS-protected; connectors is, so each one is asked in its own scope.
    owners = [tid for tid in ids if _has_bundled(tid)]
    return owners[0] if len(owners) == 1 else None


def bundled_available(tenant_id: str) -> bool:
    return bundled_configured() and bound_tenant_id() == tenant_id


def bundled_reason(tenant_id: str) -> str | None:
    """Why this organisation cannot have the bundled Fleet, in an administrator's words."""
    if not bundled_configured():
        return ("The bundled agent is not running on this server. Start compose profile "
                "`agent` and set FLEET_INTERNAL_URL and AGENT_BUILDER_URL for the API.")
    bound = bound_tenant_id()
    if bound is None:
        return ("This server hosts several organisations. Set AGENT_BOUND_TENANT_ID to the one "
                "the bundled agent belongs to.")
    if bound != tenant_id:
        return "The bundled agent on this server belongs to another organisation."
    return None


def bundled_connector(conn, tenant_id: str) -> dict | None:
    c = t("connectors")
    row = conn.execute(select(c).where(
        c.c.tenant_id == tenant_id, c.c.connector_type == FLEET_TYPE, c.c.mode == "BUNDLED",
        c.c.status != "DISCONNECTED").order_by(c.c.created_at)).mappings().first()
    return dict(row) if row else None


def public_url() -> str:
    return (settings.agent_public_url or settings.public_base_url or "").strip().rstrip("/")


TRANSPORTS = ("MAIN_SITE", "AGENT_PORT")
CA_MODES = ("INTERNAL", "SYSTEM", "CUSTOM")
#: What each transport can trust. The 8443 gateway's certificate comes from the internal CA; the
#: site's own certificate on 443 never does.
TRANSPORT_CA_MODES = {"MAIN_SITE": ("SYSTEM", "CUSTOM"), "AGENT_PORT": ("INTERNAL",)}
DEFAULT_CA_MODE = {"MAIN_SITE": "SYSTEM", "AGENT_PORT": "INTERNAL"}
MAX_CA_PEM = 32 * 1024
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----")


def relay_enabled() -> bool:
    from api.domain.agent_paths import relay_enabled as on
    return on()


def agent_server_url(transport: str = "AGENT_PORT", lan_host: str | None = None) -> str:
    """What agents enrol to. MAIN_SITE: the site itself, at the root of its host (orbit and
    osquery append /api/... to it). AGENT_PORT: the gateway, on the first LAN name or address."""
    if transport == "MAIN_SITE":
        return main_site_url()
    first = split_hosts(lan_host)[0]
    host = f"[{first}]" if ":" in first else first
    return f"https://{host}:{settings.agent_port}"


def main_site_url() -> str:
    """https://<host of AGENT_PUBLIC_URL, else PUBLIC_BASE_URL>, without a path. Raises
    BundledError with what to change when that URL cannot carry agents."""
    raw = public_url()
    which = "AGENT_PUBLIC_URL" if settings.agent_public_url.strip() else "PUBLIC_BASE_URL"
    parts = urlsplit(raw)
    if not raw or parts.scheme != "https" or not parts.hostname:
        raise BundledError(f"{which} must be the https:// address of this AuditRail for agents to "
                           "report in through the main site. Set it, or use the dedicated agent "
                           "port.", 409)
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise BundledError(
            f"{which} is {raw}, which has a path. Agents add /api/... to the root of the "
            f"site, so through the main site AuditRail must be served at the root of its host: "
            f"set AGENT_PUBLIC_URL=https://{parts.netloc} if /api/ is reachable there, or use "
            "the dedicated agent port.", 409)
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    # 443 is implied; a site served on another port keeps it, since agents must reach the site
    # exactly as people do.
    port = f":{parts.port}" if parts.port and parts.port != 443 else ""
    return f"https://{host}{port}"


def custom_ca_bundle(pem: str) -> tuple[str, list[dict]]:
    """Validate an uploaded company CA: PEM certificates only, each with CA:TRUE, at most 32 KB.
    Returns the bundle re-encoded (only what was parsed) and a summary of each certificate.
    Raises BundledError(400). The package builder checks it again before baking it in."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    if not pem or not pem.strip():
        raise BundledError("choose a PEM certificate file", 400)
    if len(pem.encode("utf-8")) > MAX_CA_PEM:
        raise BundledError("the certificate file is larger than 32 KB", 400)
    blocks = _PEM_CERT_RE.findall(pem)
    if not blocks or _PEM_CERT_RE.sub("", pem).strip():
        raise BundledError("the file must contain only PEM certificates (-----BEGIN CERTIFICATE-----); "
                           "never upload a private key", 400)
    out, certs = [], []
    for block in blocks:
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
            ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except (ValueError, x509.ExtensionNotFound):
            ca = False
        if not ca:
            raise BundledError("every certificate must be a CA certificate (basicConstraints "
                               "CA:TRUE) — upload the CA that issued the site's certificate, not "
                               "the site's own certificate", 400)
        out.append(cert.public_bytes(serialization.Encoding.PEM).decode("ascii"))
        certs.append(_cert_summary(cert))
    return "".join(out), certs


def _cert_summary(cert) -> dict:
    from cryptography.hazmat.primitives import serialization
    der = cert.public_bytes(serialization.Encoding.DER)
    after = cert.not_valid_after_utc
    return {"subject": cert.subject.rfc4514_string()[:300],
            "sha256": hashlib.sha256(der).hexdigest(),
            "not_after": after.strftime("%Y-%m-%dT%H:%M:%SZ")}


def describe_ca_bundle(pem: str | None) -> list[dict]:
    if not pem:
        return []
    from cryptography import x509
    return [_cert_summary(x509.load_pem_x509_certificate(b.encode("ascii")))
            for b in _PEM_CERT_RE.findall(pem)]


def pem_sha256(pem: str | None) -> str | None:
    return hashlib.sha256(pem.encode("ascii")).hexdigest() if pem else None


def split_hosts(raw: str | None) -> list[str]:
    hosts = [h.strip().lower() for h in re.split(r"[,\s]+", raw or "") if h.strip()]
    if not hosts:
        raise BundledError("enter the LAN host name or IP address your servers use to reach "
                           "this AuditRail", 400)
    for h in hosts:
        try:
            ipaddress.ip_address(h)
        except ValueError:
            if not _HOST_RE.match(h):
                raise BundledError(f"{h!r} is not a host name or an IP address", 400) from None
    return list(dict.fromkeys(hosts))


def _sans(hosts: list[str]) -> dict:
    ips, names = [], []
    for h in hosts:
        try:
            ipaddress.ip_address(h)
            ips.append(h)
        except ValueError:
            names.append(h)
    return {"hostnames": names, "ips": ips}


# ── HTTP: builder and Fleet ────────────────────────────────────────────────────────────

def _http(base_url: str, *, timeout: float | None = None) -> IntegrationHttp:
    # BUNDLED: sibling containers on the internal network, exempt from the SSRF guard by
    # design. engine.TRANSPORT is what the tests swap for an httpx.MockTransport.
    return IntegrationHttp(base_url, mode="BUNDLED", transport=sync_engine.TRANSPORT,
                           timeout=timeout, retries=1)


class Builder:
    """Client for _docker/agent/builder_server.py. Its port is never published."""

    def __init__(self, token: str | None = None, *, timeout: float | None = None):
        self.http = _http(settings.agent_builder_url, timeout=timeout)
        if token:
            self.http.headers["Authorization"] = f"Bearer {token}"

    def close(self) -> None:
        self.http.close()

    def pair(self) -> str:
        resp = self.http.request("POST", "/v1/pair", ok=(409,))
        if resp.status_code == 409:
            raise BundledError("the package builder is already paired with another AuditRail. "
                               "Reset its agent_pki volume to pair again (see _docker/AGENT.md).")
        token = (resp.json() or {}).get("token")
        if not token:
            raise BundledError("the package builder did not return a pairing token")
        return token

    def ca_pem(self) -> str:
        return self.http.get("/v1/ca.pem").text

    def server_cert(self, hosts: list[str]) -> dict:
        return self.http.request("POST", "/v1/server-cert", json=_sans(hosts)).json()

    def build_package(self, *, package_type: str, fleet_url: str, enroll_secret: str,
                      label: str, ca_mode: str = "INTERNAL",
                      ca_pem: str | None = None) -> tuple[dict, bytes]:
        body = {"type": package_type, "fleet_url": fleet_url, "enroll_secret": enroll_secret,
                "label": label, "ca_mode": ca_mode}
        if ca_mode == "CUSTOM":
            body["ca_pem"] = ca_pem
        meta = self.http.request("POST", "/v1/packages", json=body).json()
        if not isinstance(meta, dict) or not meta.get("id"):
            raise ConnectorError("PARSE", "the package builder returned no package id",
                                 endpoint="/v1/packages")
        data = self.http.get(f"/v1/packages/{meta['id']}").content
        return meta, data


def _fleet(token: str | None = None) -> IntegrationHttp:
    http = _http(settings.fleet_internal_url)
    if token:
        from api.integrations.connectors.fleet import authenticate
        authenticate(http, token)
    return http


def _password() -> str:
    # Fleet wants 12+ characters with a digit and a symbol.
    return secrets.token_urlsafe(24) + "-9a!"


# ── pairing ────────────────────────────────────────────────────────────────────────────

def _save_credentials(tenant_id: str, connector_id: str, creds: dict, **values) -> None:
    ct, kid = crypto.encrypt(tenant_id, connector_id, creds)
    c = t("connectors")
    with tenant_scope(tenant_id), engine.begin() as conn:
        conn.execute(update(c).where(c.c.id == connector_id, c.c.tenant_id == tenant_id).values(
            credentials_ciphertext=ct, credentials_key_id=kid,
            credentials_hint=crypto.hint(creds, ["api_token"]) if creds.get("api_token") else None,
            **values))


def enable_bundled(tenant_id: str, user_id: str | None, lan_host: str,
                   org_name: str | None = None) -> dict:
    """Pair the bundled Fleet with this organisation. Idempotent: a completed pairing is
    returned as-is without calling anything; an interrupted one resumes from the step it
    reached. Raises `BundledError`."""
    reason = bundled_reason(tenant_id)
    if reason:
        raise BundledError(reason, 403 if "another organisation" in reason else 409)
    if crypto.key_problem():
        raise BundledError("Integrations are not configured on this server: set "
                           "INTEGRATIONS_SECRET_KEY (openssl rand -base64 32) and restart.")
    hosts = split_hosts(lan_host)
    server_url = agent_server_url("AGENT_PORT", lan_host)
    c = t("connectors")

    with tenant_scope(tenant_id), engine.begin() as conn:
        row = bundled_connector(conn, tenant_id)
        if row is None:
            cid = str(uuid.uuid4())
            conn.execute(insert(c).values(
                id=cid, tenant_id=tenant_id, connector_type=FLEET_TYPE, name=BUNDLED_NAME,
                mode="BUNDLED", base_url=settings.fleet_internal_url.rstrip("/"),
                config={"apply_packs": True, "server_url": server_url,
                        "lan_host": ", ".join(hosts)},
                status="DRAFT", auto_sync=True, sync_interval_minutes=BUNDLED_SYNC_MINUTES,
                created_by_user_id=user_id))
            row = dict(conn.execute(select(c).where(c.c.id == cid)).mappings().one())
    cid = row["id"]
    creds = sync_engine._decrypt(row) if row.get("credentials_ciphertext") else {}
    if creds.get("api_token") and creds.get("enroll_secret") and creds.get("builder_token") \
            and row["status"] != "DRAFT":
        return {"connector_id": cid, "already_enabled": True,
                "server_url": (row.get("config") or {}).get("server_url")}
    config = dict(row.get("config") or {})
    if not creds:
        config.update(server_url=server_url, lan_host=", ".join(hosts))

    try:
        builder = Builder()
        try:
            if not creds.get("builder_token"):
                creds["builder_token"] = builder.pair()
                _save_credentials(tenant_id, cid, creds)
            builder.http.headers["Authorization"] = f"Bearer {creds['builder_token']}"
            cert = builder.server_cert(split_hosts(config["lan_host"]))
            config["agent_ca_pem"] = builder.ca_pem()
            config["gateway_cert_not_after"] = cert.get("not_after")
        finally:
            builder.close()

        fleet = _fleet()
        try:
            admin_token = None
            if not creds.get("admin_password"):
                password = _password()
                resp = fleet.request("POST", "/api/v1/setup", ok=(400, 403, 409, 422), json={
                    "admin": {"admin": True, "email": _ADMIN_EMAIL, "name": "AuditRail setup",
                              "password": password, "password_confirmation": password},
                    "org_info": {"org_name": (org_name or "AuditRail")[:100]},
                    "server_url": config["server_url"]})
                if not resp.is_success:
                    raise BundledError("the bundled Fleet was already set up by something other "
                                       "than this AuditRail. Recreate its fleet_mysql volume to "
                                       "start clean (see _docker/AGENT.md).")
                admin_token = (resp.json() or {}).get("token")
                creds["admin_password"] = password
                _save_credentials(tenant_id, cid, creds)
            if not creds.get("api_token"):
                if not admin_token:
                    login = fleet.request("POST", "/api/v1/fleet/login", json={
                        "email": _ADMIN_EMAIL, "password": creds["admin_password"]}).json()
                    admin_token = (login or {}).get("token")
                from api.integrations.connectors.fleet import authenticate
                authenticate(fleet, admin_token or "")
                fleet.request("PATCH", "/api/v1/fleet/config", json={
                    "server_settings": {"enable_analytics": False,
                                        "server_url": config["server_url"]},
                    "features": {"enable_software_inventory": True}})
                # A fresh address per attempt: if a previous attempt created the user but
                # stopped before its token was saved, that address is taken for good.
                # Fleet forces a password reset on users an admin creates unless told not
                # to, and refuses every API call from them until then.
                user = fleet.request("POST", "/api/v1/fleet/users/admin", json={
                    "name": "AuditRail API", "password": _password(),
                    "email": f"auditrail-api-{secrets.token_hex(4)}@auditrail.internal",
                    "global_role": "admin", "api_only": True,
                    "admin_forced_password_reset": False}).json()
                api_token = (user or {}).get("token")
                if not api_token:
                    raise BundledError("Fleet did not issue a token for the AuditRail API user")
                creds["api_token"] = api_token
                _save_credentials(tenant_id, cid, creds)
            from api.integrations.connectors.fleet import apply_packs, authenticate
            authenticate(fleet, creds["api_token"])
            if not creds.get("enroll_secret"):
                secret = secrets.token_urlsafe(32)
                fleet.request("POST", "/api/v1/fleet/spec/enroll_secret",
                              json={"spec": {"secrets": [{"secret": secret}]}})
                creds["enroll_secret"] = secret
            packs = apply_packs(fleet)
        finally:
            fleet.close()
    except ConnectorError as e:
        logger.error(f"bundled Fleet pairing failed for tenant {tenant_id}: {e.kind} {e.message}")
        raise BundledError(f"pairing stopped: {e.message}. Fix the cause and enable again — "
                           "it resumes where it stopped.", 502) from None

    _save_credentials(tenant_id, cid, creds, config=config, status="ACTIVE",
                      next_sync_at=now_iso(), last_error=None)
    activity.log(tenant_id=tenant_id, actor_user_id=user_id, action="connector.bundled_enabled",
                 entity_type="connector", entity_id=cid,
                 detail={"connector_type": FLEET_TYPE, "server_url": config["server_url"],
                         "packs_created": packs["created"]})
    return {"connector_id": cid, "already_enabled": False, "server_url": config["server_url"]}


def reissue_server_cert(tenant_id: str, user_id: str | None, lan_host: str) -> dict:
    """New gateway certificate for changed LAN names. Agents trust the CA, not the leaf, so
    nothing is reinstalled; packages already built keep enrolling to their original URL."""
    hosts = split_hosts(lan_host)
    with tenant_scope(tenant_id), engine.connect() as conn:
        row = bundled_connector(conn, tenant_id)
    if row is None or not row.get("credentials_ciphertext"):
        raise BundledError("the bundled Fleet is not enabled", 404)
    creds = sync_engine._decrypt(row)
    builder = Builder(creds.get("builder_token"))
    try:
        cert = builder.server_cert(hosts)
    except ConnectorError as e:
        raise BundledError(f"the package builder refused: {e.message}", 502) from None
    finally:
        builder.close()
    config = {**(row.get("config") or {}), "lan_host": ", ".join(hosts),
              "gateway_cert_not_after": cert.get("not_after")}
    c = t("connectors")
    with tenant_scope(tenant_id), engine.begin() as conn:
        conn.execute(update(c).where(c.c.id == row["id"], c.c.tenant_id == tenant_id)
                     .values(config=config))
    activity.log(tenant_id=tenant_id, actor_user_id=user_id, action="connector.cert_reissued",
                 entity_type="connector", entity_id=row["id"], detail={"hosts": hosts})
    return {"lan_host": config["lan_host"], "not_after": cert.get("not_after")}


# ── tokens and pins ────────────────────────────────────────────────────────────────────

def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def parse_ref(ref: str) -> tuple[str, str] | None:
    """`<tenant_id>.<token>` → its parts, or None for anything malformed."""
    tenant_id, sep, token = (ref or "").partition(".")
    if not sep or not _TENANT_RE.match(tenant_id) or not _TOKEN_RE.match(token):
        return None
    return tenant_id, token


def tls_pins(url: str, timeout: float = 5.0) -> tuple[str, str] | None:
    """(SPKI SHA-256 base64 for curl --pinnedpubkey, certificate SHA-256 hex for PowerShell)
    of the TLS certificate `url` presents, or None when it is not https or unreachable.

    Read from the live listener on purpose: TLS for AuditRail is often terminated by the
    customer's own reverse proxy, whose certificate this API cannot otherwise know."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # the pin IS the check; the chain may be internal
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=parts.hostname) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        logger.warning(f"could not read the TLS certificate of {parts.hostname}: {e!r}")
        return None
    return pins_from_der(der)


def pins_from_der(der: bytes) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert = x509.load_der_x509_certificate(der)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return (base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii"),
            hashlib.sha256(der).hexdigest())


# ── installers ─────────────────────────────────────────────────────────────────────────

def install_base(tenant_id: str, token: str) -> str:
    return f"{public_url()}/api/agent/i/{tenant_id}.{token}"


def one_liner_template(row: dict) -> str | None:
    """The copy-box command with `{ref}` where `<tenant>.<token>` goes. The token is shown to
    the creator once and never stored, so the server cannot fill it in later."""
    base = f"{public_url()}/api/agent/i/{{ref}}"
    if row["package_os"] == "MSI":
        if not row.get("install_cert_sha256"):
            return None
        return ("[Net.ServicePointManager]::SecurityProtocol='Tls12'; "
                "[Net.ServicePointManager]::ServerCertificateValidationCallback={param($s,$c) "
                "(-join ([Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData()) "
                f"| % {{ $_.ToString('x2') }})) -eq '{row['install_cert_sha256']}'}}; "
                f"iex (irm '{base}/install.ps1')")
    if not row.get("install_spki_sha256"):
        return None
    return (f"curl -k --pinnedpubkey 'sha256//{row['install_spki_sha256']}' --proto '=https' "
            f"-fsSL '{base}/install.sh' | sudo bash")


def install_sh(row: dict, base: str) -> str:
    """Linux (.deb / .rpm) and macOS (.pkg). Every URL in it is `base`."""
    os_ = row["package_os"]
    pkg = f"auditrail-agent.{OS_EXT[os_]}"
    install = {
        "DEB": 'dpkg -i "$tmp/' + pkg + '"',
        "RPM": 'rpm -Uvh --replacepkgs "$tmp/' + pkg + '"',
        "PKG": 'installer -pkg "$tmp/' + pkg + '" -target /',
    }[os_]
    sha_check = ('echo "$AR_SHA256  $tmp/' + pkg + '" | shasum -a 256 -c -' if os_ == "PKG"
                 else 'echo "$AR_SHA256  $tmp/' + pkg + '" | sha256sum -c -')
    after = {
        "DEB": _LINUX_AFTER, "RPM": _LINUX_AFTER, "PKG": _DARWIN_AFTER,
    }[os_]
    return f"""#!/usr/bin/env bash
# AuditRail agent installer: {_sh_comment(row['label'])} ({OS_LABEL[os_]})
#
# Served by your own AuditRail server. It downloads ONLY from that server, over TLS pinned to
# its public key (-k skips the CA chain, the pin is still enforced and is stricter), and checks
# the package's SHA-256 before installing it. It never contacts the internet.
# The package was built with `fleetctl package --disable-updates`: the agent (orbit + osqueryd)
# never auto-updates and never calls a public update server.
set -euo pipefail

AR_BASE='{base}'
AR_PIN='sha256//{row.get('install_spki_sha256') or ''}'
AR_SHA256='{row['package_sha256']}'

[ "$(id -u)" -eq 0 ] || {{ echo "Run this as root (… | sudo bash)." >&2; exit 1; }}
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

echo "Downloading the AuditRail agent from ${{AR_BASE%%/api/*}} …"
curl -k --pinnedpubkey "$AR_PIN" --proto '=https' -fsSL "$AR_BASE/package" -o "$tmp/{pkg}"
{sha_check}
{install}
{after}
echo "AuditRail agent installed. It reports to AuditRail within a few minutes."
"""


_LINUX_AFTER = """# --disable-updates is baked in; assert it so a hand-edited env file cannot turn them on.
if [ -f /etc/default/orbit ] && ! grep -q '^ORBIT_DISABLE_UPDATES=true' /etc/default/orbit; then
  echo 'ORBIT_DISABLE_UPDATES=true' >> /etc/default/orbit
fi
systemctl daemon-reload 2>/dev/null || true
systemctl enable --now orbit.service
systemctl restart orbit.service"""

_DARWIN_AFTER = """# --disable-updates is baked into the LaunchDaemon's environment; say so if it is not.
/usr/libexec/PlistBuddy -c 'Print :EnvironmentVariables:ORBIT_DISABLE_UPDATES' \\
  /Library/LaunchDaemons/com.fleetdm.orbit.plist 2>/dev/null | grep -q true \\
  || echo "warning: ORBIT_DISABLE_UPDATES is not set in com.fleetdm.orbit.plist" >&2"""


def install_ps1(row: dict, base: str) -> str:
    """Windows (.msi). Run in Windows PowerShell 5.1 as Administrator."""
    return f"""# AuditRail agent installer: {_sh_comment(row['label'])} ({OS_LABEL['MSI']})
#
# Served by your own AuditRail server. It downloads ONLY from that server, over TLS pinned to
# that server certificate's SHA-256 thumbprint, checks the package's SHA-256, then installs it
# silently with msiexec. It never contacts the internet. The package was built with
# `fleetctl package --disable-updates`, so the agent never auto-updates either.
# Run in Windows PowerShell 5.1 (powershell.exe) as Administrator.
$ErrorActionPreference = 'Stop'
$ArBase = '{base}'
$ArThumbprint = '{row.get('install_cert_sha256') or ''}'
$ArSha256 = '{row['package_sha256']}'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::ServerCertificateValidationCallback = {{
    param($sender, $cert, $chain, $errors)
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($cert.GetRawCertData())
    (-join ($hash | ForEach-Object {{ $_.ToString('x2') }})) -eq $ArThumbprint
}}

$msi = Join-Path $env:TEMP 'auditrail-agent.msi'
Write-Host "Downloading the AuditRail agent from your AuditRail server ..."
(New-Object Net.WebClient).DownloadFile("$ArBase/package", $msi)
if ((Get-FileHash -Algorithm SHA256 -Path $msi).Hash.ToLower() -ne $ArSha256) {{
    Remove-Item $msi -Force
    throw 'The downloaded package does not match its SHA-256. Nothing was installed.'
}}
$p = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart') -Wait -PassThru
Remove-Item $msi -Force
if ($p.ExitCode -ne 0) {{ throw "msiexec /i failed with exit code $($p.ExitCode)" }}
Write-Host 'AuditRail agent installed. It reports to AuditRail within a few minutes.'
"""


def _sh_comment(text: str) -> str:
    return "".join(ch for ch in (text or "") if ch.isprintable() and ch not in "\r\n")[:120]


def package_filename(row: dict) -> str:
    ver = re.sub(r"[^A-Za-z0-9.]+", "", row.get("orbit_version") or "") or "agent"
    return f"auditrail-agent-{row['package_os'].lower()}-{ver}.{OS_EXT[row['package_os']]}"


# ── enrolment builds ───────────────────────────────────────────────────────────────────

def build_enrollment(tenant_id: str, enrollment_id: str) -> str:
    """BUILDING → READY or FAILED. Runs as a BackgroundTask; never raises."""
    ae, files = t("agent_enrollments"), t("files")
    saved_key = None
    try:
        with tenant_scope(tenant_id), engine.connect() as conn:
            row = conn.execute(select(ae).where(ae.c.id == enrollment_id,
                                                ae.c.tenant_id == tenant_id)).mappings().first()
            conn_row = conn.execute(select(t("connectors")).where(
                t("connectors").c.id == row["connector_id"])).mappings().first() if row else None
        if row is None or row["status"] != "BUILDING":
            return "SKIPPED"
        if conn_row is None or not conn_row["credentials_ciphertext"]:
            raise BundledError("the bundled Fleet is not paired")
        creds = sync_engine._decrypt(dict(conn_row))
        config = conn_row["config"] or {}
        # Rows from before 1.6.0 carry no fleet_url: they were all the connector's 8443 URL.
        fleet_url = row.get("fleet_url") or config.get("server_url")
        if not (creds.get("enroll_secret") and creds.get("builder_token") and fleet_url):
            raise BundledError("the bundled Fleet pairing is incomplete — enable it again")
        ca_mode = row.get("ca_mode") or "INTERNAL"
        ca_pem = config.get("agent_custom_ca_pem") if ca_mode == "CUSTOM" else None
        if ca_mode == "CUSTOM" and (not ca_pem or pem_sha256(ca_pem) != row.get("ca_sha256")):
            raise BundledError("the custom CA certificate changed or was removed while this "
                               "package was waiting to build — create the package again")
        pins = tls_pins(public_url())
        builder = Builder(creds["builder_token"], timeout=settings.agent_build_timeout_seconds)
        try:
            meta, data = builder.build_package(
                package_type=OS_EXT[row["package_os"]], fleet_url=fleet_url,
                enroll_secret=creds["enroll_secret"], label=row["label"], ca_mode=ca_mode,
                ca_pem=ca_pem)
        finally:
            builder.close()
        sha = hashlib.sha256(data).hexdigest()
        if meta.get("sha256") and meta["sha256"].lower() != sha:
            raise BundledError("the package changed in transit (SHA-256 mismatch)")
        name = package_filename({**dict(row), "orbit_version": meta.get("orbit_version")})
        saved_key, file_sha, size = storage.save(tenant_id, data, name)
        fid = str(uuid.uuid4())
        with tenant_scope(tenant_id), engine.begin() as conn:
            conn.execute(insert(files).values(
                id=fid, tenant_id=tenant_id, storage_key=saved_key, original_name=name,
                mime_type="application/octet-stream", size_bytes=size, sha256=file_sha,
                purpose="AGENT_PACKAGE", created_at=now_iso()))
            res = conn.execute(update(ae).where(
                ae.c.id == enrollment_id, ae.c.tenant_id == tenant_id, ae.c.status == "BUILDING"
            ).values(status="READY", package_file_id=fid, package_sha256=sha,
                     orbit_version=meta.get("orbit_version"),
                     osquery_version=meta.get("osquery_version"), build_error=None,
                     install_spki_sha256=pins[0] if pins else None,
                     install_cert_sha256=pins[1] if pins else None))
            if not res.rowcount:
                raise _Revoked()
        saved_key = None
        status = "READY"
        detail = {"os": row["package_os"], "sha256": sha, "orbit_version": meta.get("orbit_version"),
                  "transport": row.get("transport"), "ca_mode": ca_mode}
    except _Revoked:
        return "REVOKED"
    except Exception as e:  # noqa: BLE001 — a background task must never raise
        message = e.message if isinstance(e, (BundledError, ConnectorError)) else \
            "the package build failed — see the server log"
        if not isinstance(e, (BundledError, ConnectorError)):
            logger.error(f"agent package build {enrollment_id} crashed: {e!r}")
        else:
            logger.warning(f"agent package build {enrollment_id} failed: {message}")
        if saved_key:
            storage.delete(saved_key)
        try:
            with tenant_scope(tenant_id), engine.begin() as conn:
                conn.execute(update(ae).where(ae.c.id == enrollment_id, ae.c.tenant_id == tenant_id,
                                              ae.c.status == "BUILDING")
                             .values(status="FAILED", build_error=message[:1000]))
        except Exception as e2:  # noqa: BLE001
            logger.error(f"could not record the failed build {enrollment_id}: {e2!r}")
        status, detail = "FAILED", {"error": message[:300]}
    activity.log(tenant_id=tenant_id, actor_user_id=None,
                 action="server.enrollment_ready" if status == "READY" else "server.enrollment_failed",
                 entity_type="agent_enrollment", entity_id=enrollment_id, detail=detail)
    return status


class _Revoked(Exception):
    """Revoked while building: the finished package is discarded (the row was rolled back)."""


def effective_status(row: dict, now: str | None = None) -> str:
    now = now or now_iso()
    if row["status"] == "BUILDING":
        import datetime as dt
        started = dt.datetime.fromisoformat(row["created_at"].replace("Z", "+00:00"))
        age = dt.datetime.now(dt.timezone.utc) - started
        if age > dt.timedelta(minutes=BUILD_STALE_MINUTES):
            return "FAILED"
    if row["status"] == "READY" and (row.get("download_expires_at") or "") <= now:
        return "EXPIRED"
    return row["status"]


def downloadable(row: dict, now: str | None = None) -> bool:
    return (effective_status(row, now) == "READY" and row.get("revoked_at") is None
            and row["download_count"] < row["max_downloads"])


def safe_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


def summary_counts(conn, tenant_id: str) -> dict:
    """The five Servers cards."""
    import datetime as dt
    ih, hc = t("integration_hosts"), t("host_check_results")
    live = (ih.c.tenant_id == tenant_id) & (ih.c.status != "REMOVED")
    enrolled = conn.execute(select(func.count()).select_from(ih).where(live)).scalar()
    day_ago = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    online = conn.execute(select(func.count()).select_from(ih).where(
        live, ih.c.status == "ONLINE", ih.c.last_seen_at >= day_ago)).scalar()
    failing_checks = conn.execute(select(func.count()).select_from(
        hc.join(ih, (ih.c.id == hc.c.host_id) & (ih.c.tenant_id == hc.c.tenant_id))).where(
        live, hc.c.result == "FAIL")).scalar()
    failing_hosts = conn.execute(select(func.count(func.distinct(hc.c.host_id))).select_from(
        hc.join(ih, (ih.c.id == hc.c.host_id) & (ih.c.tenant_id == hc.c.tenant_id))).where(
        live, hc.c.result == "FAIL")).scalar()
    return {"enrolled": enrolled, "online_24h": online, "failing_checks": failing_checks,
            "failing_hosts": failing_hosts}


def kind_counts(conn, tenant_id: str) -> dict:
    """Live hosts per effective kind (#97): the Servers / Workstations chips."""
    ih = t("integration_hosts")
    kind = host_kinds.effective_col(ih)
    counts = dict(conn.execute(select(kind, func.count()).where(
        ih.c.tenant_id == tenant_id, ih.c.status != "REMOVED").group_by(kind)).all())
    return {k: counts.get(k, 0) for k in host_kinds.KINDS}
