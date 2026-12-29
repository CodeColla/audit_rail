"""
Central runtime configuration — every tunable lives here, loaded from .env.

Import `settings` (a cached singleton). Nothing else in api/ should read
os.environ directly.
"""

import os
from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INSECURE_DEV_JWT_SECRET = "dev-only-insecure-secret-change-me"
# Public placeholders shipped in this repo (the default, _docker/env/api.env.example and
# .env.example). Anyone can read them, so api/main.py refuses to start with any of them.
INSECURE_JWT_SECRETS = frozenset({
    INSECURE_DEV_JWT_SECRET,
    "CHANGE_ME",
    "change-me-to-a-real-secret-at-least-32-bytes-long",
})

TRUST_LINK_SECRET_MIN_LENGTH = 32
# The same public placeholders, plus the one shipped for TRUST_LINK_SECRET itself.
INSECURE_TRUST_LINK_SECRETS = INSECURE_JWT_SECRETS | frozenset({
    "change-me-to-a-different-secret-at-least-32-bytes-long",
})


def trust_link_secret_problem(secret: str | None, jwt_secret: str | None) -> str | None:
    """Why TRUST_LINK_SECRET cannot key public trust-page links, or None when it can (#33).

    Public document refs are HMACs under this key. It is deliberately NOT derived from
    JWT_SECRET: rotating the session key must not move every public link, and a leaked public
    ref must say nothing about the key that signs sessions. Never echo the value.
    """
    value = (secret or "").strip()
    if not value:
        return "not set"
    if value in INSECURE_TRUST_LINK_SECRETS:
        return "a public placeholder from this repo"
    if len(value) < TRUST_LINK_SECRET_MIN_LENGTH:
        return f"shorter than {TRUST_LINK_SECRET_MIN_LENGTH} characters"
    if value == (jwt_secret or "").strip():
        return "the same value as JWT_SECRET"
    return None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=os.path.join(BASE_DIR, ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── Database ────────────────────────────────────────────────────────────
    # PostgreSQL (docker-compose.yml). Host port is 5434: Probo holds 5432 and
    # emp_erp_mcp holds 5433 on this machine. db/schema.sql stays the canonical
    # schema (no ORM models).
    database_url: str = (
        "postgresql+psycopg://audit:audit@localhost:5434/audit_rail"
    )
    # Owner role for DDL, seeds and migrations (scripts/). The API itself must connect as
    # `app_rw` via database_url: a table owner bypasses RLS. Unset = same as database_url.
    database_owner_url: str | None = None

    # ── API server ──────────────────────────────────────────────────────────
    # 5007/3002 so emp_erp_mcp (5005/3001) can run alongside.
    api_host: str = "127.0.0.1"
    api_port: int = 5007
    cors_origins: List[str] = ["http://localhost:3002"]

    # ── Auth (M1) ───────────────────────────────────────────────────────────
    # Kept so tests and scripts can import settings without an env file; startup refuses it.
    jwt_secret: str = INSECURE_DEV_JWT_SECRET
    jwt_algorithm: str = "HS256"
    jwt_expiry_hours: int = 12
    # Keys the public trust page's document refs (#33). Empty = trust pages cannot be published
    # and the public trust routes answer 404; startup refuses if a page is already published.
    trust_link_secret: str = ""

    # ── Reverse proxy ───────────────────────────────────────────────────────
    # Comma-separated IPs/CIDRs of proxies whose X-Forwarded-For is believed (uvicorn reads the
    # same FORWARDED_ALLOW_IPS variable). Never "*": that lets any client pick its own address.
    forwarded_allow_ips: str = "127.0.0.1"

    # ── Evidence vault (local disk now, S3-compatible later — decision D4) ──
    vault_dir: str = os.path.join(BASE_DIR, "data", "vault")
    max_upload_mb: int = 25

    # ── Recurring-task scheduler (M5) ───────────────────────────────────────
    # Disabled in tests (deterministic); the engine functions are called
    # directly there. In dev it flips overdue runs on an interval.
    scheduler_enabled: bool = True
    scheduler_interval_minutes: int = 60
    # Outbound webhook delivery worker (#30). Runs only when the scheduler is enabled.
    webhook_flush_seconds: int = 30

    # ── Outbound email (#26) ────────────────────────────────────────────────
    # Empty smtp_host = mail disabled: the app starts, actions succeed, and no
    # email rows are written. Secrets belong in the env file, never in the repo.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    smtp_timeout_seconds: float = 10.0
    mail_from: str = "hello@srassociates.co"
    # Base URL of the web UI, used to build links inside emails.
    public_base_url: str = "http://localhost:3002"

    # ── [1.4.0 #36] Integrations ────────────────────────────────────────────────
    # AES-256-GCM key for connector credentials: base64 of exactly 32 bytes
    # (`openssl rand -base64 32`). Its own key, never JWT_SECRET or TRUST_LINK_SECRET.
    # CONNECTOR_ENCRYPTION_KEY is the older name and is read only when this one is empty.
    integrations_secret_key: str = ""
    connector_encryption_key: str = ""
    # Comma-separated retired keys, still accepted for decryption so a rotation does not
    # strand stored credentials. Each successful sync re-encrypts under the current key.
    integrations_old_secret_keys: str = ""
    # true on-prem, where the tools sit on the LAN. FALSE on CloudPay: a tenant-supplied URL
    # must not be able to reach the internal network or cloud metadata.
    integrations_allow_private_targets: bool = True
    integrations_http_timeout_seconds: float = 20.0
    integrations_sync_poll_seconds: int = 300
    # A RUNNING sync older than this is treated as interrupted and released.
    integrations_sync_lease_minutes: int = 60

    # ── [1.4.0 #56] Bundled Fleet + offline auditrail-agent ──────────────────────────────
    # All empty = profile `agent` is not running: the bundled Fleet is not offered and Servers
    # still lists hosts from any external connector. Internal Docker URLs, never published.
    fleet_internal_url: str = ""                 # http://audit-rail-fleet:8080
    agent_builder_url: str = ""                  # http://audit-rail-agent-builder:8000
    # How installers reach THIS AuditRail on the LAN (https://auditrail.lan). Empty = the
    # PUBLIC_BASE_URL. Must be https for the pinned one-liners.
    agent_public_url: str = ""
    # The gateway port agents enrol through (the only port the agent profile publishes).
    agent_port: int = 8443
    agent_download_ttl_hours: int = 24
    agent_max_downloads: int = 10
    # The one organisation the bundled Fleet belongs to (free Fleet has no teams). Empty = the
    # only organisation, or the one that already enabled it.
    agent_bound_tenant_id: str = ""
    # A package build (MSI under Wine especially) can take minutes.
    agent_build_timeout_seconds: float = 900.0
    # [1.6.0 #96 relay toggle]
    # The agent relay (#96): agents report in through this API on the site's own 443, streamed to
    # FLEET_INTERNAL_URL. Effective only when FLEET_INTERNAL_URL is set; set false to keep agents
    # on the dedicated AGENT_PORT gateway only.
    agent_relay_enabled: bool = True
    # ── [1.4.0 #69] Vulnerability management and the bundled VAPT runner ───────────────────
    # The runner's internal URL (compose profile `vapt`, never published). Empty = the bundled
    # scanner is not offered; report imports still work. e.g. http://audit-rail-vapt:8000
    vapt_runner_url: str = ""
    # One-time pairing secret shared with the runner's VAPT_PAIRING_KEY. "Enable bundled VAPT"
    # trades it for a runner token, which is stored encrypted on a `vapt` connector (#36).
    vapt_pairing_key: str = ""
    vapt_poll_seconds: int = 60
    vapt_schedule_poll_minutes: int = 5
    # A bundled scan still RUNNING after this long is marked FAILED ("runner stopped answering").
    vapt_scan_timeout_minutes: int = 360
    # Days before an SLA due date when the owner gets the "due soon" bell.
    vuln_sla_warn_days: int = 7


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
