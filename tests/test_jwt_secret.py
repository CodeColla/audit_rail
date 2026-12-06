"""Startup refuses an empty or public JWT_SECRET (issue #23).

None of these use the `app_client` fixture: the check runs before the lifespan touches Postgres,
so they need no database.
"""

import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

import api.main as main
from api.core.config import INSECURE_DEV_JWT_SECRET, INSECURE_JWT_SECRETS, settings

REPO = Path(__file__).resolve().parent.parent
REFUSED = sorted(INSECURE_JWT_SECRETS) + ["", "   ", "\t\n", f"  {INSECURE_DEV_JWT_SECRET}  ",
                                          " CHANGE_ME "]


@pytest.mark.parametrize("bad", REFUSED)
def test_refuses_missing_or_public_secret(bad):
    with pytest.raises(RuntimeError, match="JWT_SECRET") as exc:
        main._check_jwt_secret(bad)
    message = str(exc.value)
    assert "openssl rand -hex 32" in message
    if bad.strip():
        assert bad.strip() not in message, "the error must not echo the secret"


def test_accepts_a_real_secret():
    main._check_jwt_secret("a-real-secret-for-this-test-only-0123456789")


def test_lifespan_refuses_before_touching_the_database(monkeypatch):
    def no_db():
        raise AssertionError("the JWT check must run before the database preflight")

    monkeypatch.setattr(settings, "jwt_secret", INSECURE_DEV_JWT_SECRET)
    monkeypatch.setattr(main, "_preflight", no_db)

    async def boot():
        async with main.lifespan(main.app):
            pass

    with pytest.raises(RuntimeError, match="JWT_SECRET is a public placeholder"):
        asyncio.run(boot())


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _accepts(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


@pytest.mark.parametrize("secret", [INSECURE_DEV_JWT_SECRET, "", "CHANGE_ME"])
def test_uvicorn_exits_without_binding_the_port(secret):
    port = _free_port()
    env = {**os.environ, "JWT_SECRET": secret, "SCHEDULER_ENABLED": "false"}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1",
         "--port", str(port)],
        cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    bound = False
    try:
        deadline = time.monotonic() + 30
        while proc.poll() is None and time.monotonic() < deadline:
            bound = bound or _accepts(port)
            time.sleep(0.05)
        if proc.poll() is None:
            pytest.fail("uvicorn did not exit within 30s with an unsafe JWT_SECRET")
        output = proc.stdout.read()
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.stdout.close()

    assert proc.returncode != 0
    assert not bound, "the port must never accept a connection"
    assert "so the API will not start" in output
    assert "JWT_SECRET=$(openssl rand -hex 32)" in output
    assert "Application startup failed" in output
    if secret:
        assert secret not in output, "the error must not echo the secret"
