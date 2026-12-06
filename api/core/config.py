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


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
