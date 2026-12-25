"""Test fixtures — an isolated PostgreSQL database seeded with one tenant + users.

Requires Postgres to be up:  docker compose up -d   (host port 5434)

We use a dedicated `audit_rail_test` database (created on demand) and reset its
`public` schema at the start of the session, so tests never touch dev data.
DATABASE_URL is set before any `api.*` import so the engine singleton binds to it.
"""

import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

NOW = "2026-07-16T00:00:00Z"
PG_USER, PG_PASS, PG_HOST, PG_PORT = "audit", "audit", "localhost", "5434"
TEST_DB = "audit_rail_test"
# TEST_DATABASE_URL wins; DATABASE_URL is accepted too (it is what the e2e env file sets).
# Unset, the repo's original local default applies. Either way the target must pass the guard
# in _ensure_test_database() below, so a stray env var cannot point the suite at real data.
TEST_URL = (
    os.environ.get("TEST_DATABASE_URL")
    or os.environ.get("DATABASE_URL")
    or f"postgresql+psycopg://{PG_USER}:{PG_PASS}@{PG_HOST}:{PG_PORT}/{TEST_DB}"
)

# ── point the app at the TEST database, at conftest IMPORT time ────────────────────────
# This must happen here, not inside the fixture. pytest imports conftest before any test
# module, but test modules are imported at COLLECTION time — before fixtures run. So a test
# file with a module-level `from api.x import ...` would construct api.config.settings (and
# therefore api.core.database.engine) while DATABASE_URL still pointed at the DEV database, and
# the whole session would then run against dev data: seeded logins would 401 and seeds would
# collide. Setting it here makes module-level api imports safe.
# Issue #25: the app must run as the NON-OWNER role app_rw, so RLS actually applies to it. The
# schema is built with the owner URL (TEST_URL); the app gets TEST_APP_DATABASE_URL. Without it,
# main.py's posture check refuses to start, and app_client below says why.
TEST_APP_URL = os.environ.get("TEST_APP_DATABASE_URL")
os.environ["DATABASE_URL"] = TEST_APP_URL or TEST_URL
os.environ["DATABASE_OWNER_URL"] = TEST_URL
os.environ.setdefault("JWT_SECRET", "test-secret-not-for-production-use")
# Public trust-page links (#33) are keyed by their own secret; tests that need it missing patch it.
os.environ.setdefault("TRUST_LINK_SECRET", "test-trust-link-secret-not-for-production-0001")
# Connector credentials (#36) are sealed with their own AES-256-GCM key (base64 of 32 bytes).
os.environ.setdefault("INTEGRATIONS_SECRET_KEY", "dGVzdC1pbnRlZ3JhdGlvbnMta2V5LTMyLWJ5dGVzISE=")
os.environ["SCHEDULER_ENABLED"] = "false"
os.environ.setdefault("VAULT_DIR", tempfile.mkdtemp(prefix="ar-test-vault-"))


def _ensure_test_database() -> None:
    """Create the test database on demand, after a guard.

    reset_schema() drops the target's schema, so the guard is the only line between a test
    run and a real database: refuse the exact name `sr_auditrail`, and anything whose name
    does not say it is a test or e2e database. The admin connection goes to the `postgres`
    maintenance database on the same server, and only a missing test database is created.
    """
    import re
    from sqlalchemy.engine import make_url

    url = make_url(TEST_URL)
    name = url.database or ""
    if name == "sr_auditrail" or not re.fullmatch(r"[A-Za-z0-9_]+", name) \
            or not ("e2e" in name or "test" in name):
        pytest.exit(
            f"\nRefusing to run tests against database {name!r}: the name must contain "
            f"'e2e' or 'test' and must not be 'sr_auditrail'.\n",
            returncode=1,
        )
    try:
        admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT",
                              future=True)
        with admin.connect() as c:
            exists = c.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :d"), {"d": name}
            ).scalar()
            if not exists:
                c.execute(text(f'CREATE DATABASE "{name}"'))
        admin.dispose()
    except Exception as e:  # noqa: BLE001 — surface a helpful message, not a stack trace
        pytest.exit(
            f"\nCannot reach PostgreSQL for {name!r} ({e.__class__.__name__}).\n"
            f"Start it first:  docker compose up -d\n",
            returncode=1,
        )


@pytest.fixture(scope="session")
def app_client():
    if not TEST_APP_URL:
        pytest.exit(
            "\nSet TEST_APP_DATABASE_URL to the app_rw role's URL (db/migrations/"
            "25-row-level-security.sql). The suite must run as a non-owner role.\n",
            returncode=1,
        )
    _ensure_test_database()   # env already points at it — see the note above

    from _db import apply_schema, reset_schema  # noqa: E402  (after env is set)

    engine = create_engine(TEST_URL, future=True)
    with engine.begin() as conn:
        reset_schema(conn)
        apply_schema(conn)
        # DROP SCHEMA removes app_rw's grants. Re-apply the idempotent #25 migration so the
        # app role can see the tables it is supposed to use under RLS.
        from _db import split_sql  # noqa: E402
        migs = Path(__file__).resolve().parents[1] / "db" / "migrations"
        # 33 too: it grants app_rw EXECUTE on the #33 pre-tenant lookups (idempotent).
        for name in ("25-row-level-security.sql", "33-trust-center.sql"):
            for stmt in split_sql((migs / name).read_text()):
                conn.execute(text(stmt))

        from api.core.auth import hash_password  # noqa: E402

        tid, admin_id, member_id = (str(uuid.uuid4()) for _ in range(3))
        conn.execute(text("INSERT INTO tenants (id,name,slug,status,created_at) "
                          "VALUES (:i,:n,:s,:st,:c)"),
                     {"i": tid, "n": "KIAM", "s": "kiam", "st": "active", "c": NOW})
        for uid_, email, name, pw, admin_flag in [
            (admin_id, "admin@kiam.example", "Admin", "secret1", 1),
            (member_id, "member@kiam.example", "Member", "secret2", 0),
        ]:
            conn.execute(text(
                "INSERT INTO users (id,email,full_name,password_hash,auth_provider,"
                "is_platform_admin,status,created_at) "
                "VALUES (:i,:e,:f,:p,:a,:ia,:s,:c)"),
                {"i": uid_, "e": email, "f": name, "p": hash_password(pw),
                 "a": "local", "ia": admin_flag, "s": "active", "c": NOW})
        for uid_, role in [(admin_id, "admin"), (member_id, "member")]:
            conn.execute(text("INSERT INTO tenant_members (id,tenant_id,user_id,role,"
                              "created_at) VALUES (:i,:t,:u,:r,:c)"),
                         {"i": str(uuid.uuid4()), "t": tid, "u": uid_,
                          "r": role, "c": NOW})
        conn.execute(text(
            "INSERT INTO domains (id,tenant_id,code,name,sort_order) "
            "VALUES (:i,:t,'AM','Access Management',0)"),
            {"i": str(uuid.uuid4()), "t": tid})
    engine.dispose()

    from fastapi.testclient import TestClient
    from api.main import app
    with TestClient(app) as client:
        yield client


def token(client, email, password):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]
