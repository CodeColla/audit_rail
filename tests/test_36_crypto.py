"""#36 — connector credentials at rest: AES-256-GCM, AAD binding, rotation, the startup check,
and that no response or log line ever carries a secret."""

import base64
import os

import pytest
from sqlalchemy import text as sqltext

from api.core.config import settings
from api.integrations import crypto
from tests.test_36_framework import DEMO_KEY, _q, _scalar, connect, demo, org, sync  # noqa: F401

KEY_A = base64.b64encode(b"A" * 32).decode()
KEY_B = base64.b64encode(b"B" * 32).decode()
SECRET = {"token": "ghp_TopSecretValueForTheCryptoTests_9876"}


@pytest.fixture
def keys(monkeypatch):
    """Set the current / old / legacy-name keys for one test."""
    def _set(current="", old="", legacy=""):
        monkeypatch.setattr(settings, "integrations_secret_key", current)
        monkeypatch.setattr(settings, "integrations_old_secret_keys", old)
        monkeypatch.setattr(settings, "connector_encryption_key", legacy)
    return _set


def test_round_trip_and_key_id(keys):
    keys(KEY_A)
    ct, kid = crypto.encrypt("t1", "c1", SECRET)
    assert kid == crypto.key_id(b"A" * 32) and len(kid) == 8
    assert SECRET["token"] not in ct and ct.startswith("v1:")
    assert crypto.decrypt("t1", "c1", ct, kid) == SECRET
    ct2, _ = crypto.encrypt("t1", "c1", SECRET)
    assert ct2 != ct                                         # fresh nonce every time


def test_aad_binds_the_ciphertext_to_its_tenant_and_connector(keys):
    keys(KEY_A)
    ct, kid = crypto.encrypt("tenant-a", "conn-1", SECRET)
    for tenant, conn in (("tenant-b", "conn-1"), ("tenant-a", "conn-2")):
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(tenant, conn, ct, kid)


def test_tampering_is_detected(keys):
    keys(KEY_A)
    ct, kid = crypto.encrypt("t", "c", SECRET)
    raw = bytearray(base64.b64decode(ct[3:]))
    raw[-1] ^= 1
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt("t", "c", "v1:" + base64.b64encode(bytes(raw)).decode(), kid)
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt("t", "c", "v9:" + ct[3:], kid)


def test_rotation_reads_old_keys_and_flags_a_rewrap(keys):
    keys(KEY_A)
    ct, kid_a = crypto.encrypt("t", "c", SECRET)
    keys(KEY_B, old=KEY_A)
    assert crypto.decrypt("t", "c", ct, kid_a) == SECRET
    assert crypto.needs_rewrap(kid_a) is True
    assert crypto.known_key_ids() == {kid_a, crypto.key_id(b"B" * 32)}
    keys(KEY_B)
    with pytest.raises(crypto.CryptoError, match="does not have"):
        crypto.decrypt("t", "c", ct, kid_a)


def test_legacy_variable_name_is_a_fallback(keys):
    keys("", legacy=KEY_A)
    assert crypto.key_problem() is None
    ct, kid = crypto.encrypt("t", "c", SECRET)
    assert kid == crypto.key_id(b"A" * 32)
    keys(KEY_B, legacy=KEY_A)                     # the new name wins when both are set
    assert crypto.current_key_id() == crypto.key_id(b"B" * 32)


@pytest.mark.parametrize("bad,problem", [("", "not set"), ("not-base64!!", "32 bytes"),
                                         (base64.b64encode(b"short").decode(), "32 bytes")])
def test_unusable_keys_are_reported_without_echoing_them(keys, bad, problem):
    keys(bad)
    assert problem in crypto.key_problem()
    with pytest.raises(crypto.CryptoError) as e:
        crypto.encrypt("t", "c", SECRET)
    assert bad == "" or bad not in str(e.value)


def test_urlsafe_base64_is_accepted(keys):
    raw = os.urandom(32)
    keys(base64.urlsafe_b64encode(raw).decode().rstrip("="))
    assert crypto.current_key_id() == crypto.key_id(raw)


def test_hint_and_redact():
    assert crypto.hint({"token": "abcdefghijkl1234"}, ["token"]) == "•••• 1234"
    assert crypto.hint({"token": "short"}, ["token"]) == "••••"
    assert crypto.hint({}, ["token"]) is None
    pem = "-----BEGIN KEY-----\nAAAAsecretline1\nBBBBsecretline2\n-----END KEY-----\n"
    msg = crypto.redact(f"failed with abcdefghijkl1234 and BBBBsecretline2", {"t": "abcdefghijkl1234",
                                                                             "k": pem})
    assert "abcdefghijkl1234" not in msg and "BBBBsecretline2" not in msg


# ── through the API ─────────────────────────────────────────────────────────────────────

def test_rotation_rewraps_on_the_next_successful_sync(app_client, demo, keys):  # noqa: F811
    keys(KEY_A)
    _tid, h = org(app_client)
    c = connect(app_client, h)
    assert _scalar("SELECT credentials_key_id FROM connectors WHERE id=:c", c=c["id"]) == \
        crypto.key_id(b"A" * 32)
    keys(KEY_B, old=KEY_A)
    sync(app_client, h, c["id"])
    row = _q("SELECT credentials_key_id, credentials_ciphertext FROM connectors WHERE id=:c",
             c=c["id"])[0]
    assert row["credentials_key_id"] == crypto.key_id(b"B" * 32)
    keys(KEY_B)
    assert crypto.decrypt(_tid, c["id"], row["credentials_ciphertext"],
                          row["credentials_key_id"]) == {"api_key": DEMO_KEY}


def test_create_with_credentials_needs_a_key(app_client, demo, keys):  # noqa: F811
    keys("")
    _tid, h = org(app_client)
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "_e2e_demo", "name": "No key", "credentials": {"api_key": DEMO_KEY}})
    assert r.status_code == 409 and "INTEGRATIONS_SECRET_KEY" in r.json()["detail"]


def test_startup_refuses_a_credential_it_cannot_decrypt(app_client, demo, keys):  # noqa: F811
    from api.main import _check_integrations_key
    keys(KEY_A)
    tid, h = org(app_client)
    connect(app_client, h)
    _check_integrations_key([tid])
    keys(KEY_B)
    with pytest.raises(RuntimeError, match="does not have") as e:
        _check_integrations_key([tid])
    assert KEY_A not in str(e.value) and KEY_B not in str(e.value)
    assert crypto.key_id(b"A" * 32) in str(e.value)
    keys(KEY_B, old=KEY_A)
    _check_integrations_key([tid])
    keys("")
    with pytest.raises(RuntimeError):
        _check_integrations_key([tid])


def test_startup_only_warns_when_unset_and_nothing_is_stored(app_client, keys):
    from loguru import logger
    from api.main import _check_integrations_key
    keys("")
    tid, _h = org(app_client)
    lines: list[str] = []
    sink = logger.add(lambda m: lines.append(str(m)), level="WARNING")
    try:
        _check_integrations_key([tid])
    finally:
        logger.remove(sink)
    assert any("INTEGRATIONS_SECRET_KEY is not set" in line for line in lines)


def test_no_response_ever_contains_the_secret(app_client, demo, monkeypatch):  # noqa: F811
    from api.integrations import engine
    secret = "demo-ultra-secret-value-that-must-never-leave-0001"
    _tid, h = org(app_client)
    seen: list[str] = []

    def call(method, url, **kw):
        r = getattr(app_client, method)(url, headers=h, **kw)
        seen.append(r.text)
        return r

    c = call("post", "/api/connectors", json={
        "connector_type": "_e2e_demo", "name": "Secretive", "config": {"fail": "partial"},
        "credentials": {"api_key": secret}}).json()
    cid = c["id"]
    call("post", f"/api/connectors/{cid}/test")
    s = call("post", f"/api/connectors/{cid}/sync").json()
    call("patch", f"/api/connectors/{cid}", json={"config": {"fail": "crash"}})
    call("post", f"/api/connectors/{cid}/sync")
    call("patch", f"/api/connectors/{cid}", json={"name": "Secretive 2", "credentials": {"api_key": ""}})
    eid = _scalar("SELECT evidence_id FROM evidence_sources WHERE connector_id=:c", c=cid)
    for url in ["/api/connectors", f"/api/connectors/{cid}", "/api/connectors/types",
                f"/api/connectors/{cid}/syncs", f"/api/connectors/{cid}/syncs.csv",
                f"/api/connectors/{cid}/syncs/{s['sync_id']}", f"/api/connectors/{cid}/errors",
                f"/api/connectors/{cid}/objects", f"/api/connectors/{cid}/hosts",
                f"/api/connectors/{cid}/evidence", f"/api/connectors/evidence/{eid}/snapshots",
                f"/api/evidence/{eid}", "/api/evidence", f"/api/evidence/{eid}/file"]:
        r = call("get", url)
        assert r.status_code == 200, (url, r.status_code)
    call("delete", f"/api/connectors/{cid}")
    assert len(seen) > 15
    assert not any(secret in body for body in seen)
    assert not any("credentials_ciphertext" in body for body in seen)
    # nor in the database's own text columns, other than the ciphertext itself
    for row in _q("SELECT message FROM connector_sync_errors WHERE connector_id=:c", c=cid):
        assert secret not in row["message"]
    for row in _q("SELECT detail FROM activity_log WHERE entity_id=:c", c=cid):
        assert secret not in (row["detail"] or "")
    assert secret not in (_scalar("SELECT last_error FROM connectors WHERE id=:c", c=cid) or "")
    assert engine.TRANSPORT is None
