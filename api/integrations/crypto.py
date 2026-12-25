"""Connector credentials at rest: AES-256-GCM under INTEGRATIONS_SECRET_KEY (#36).

The key is its own secret, never derived from JWT_SECRET or TRUST_LINK_SECRET: rotating the
session key must not strand every stored GitHub token, and a leaked session key must say
nothing about them.

The associated data is `tenant_id:connector_id`, so a ciphertext copied onto another row or
into another tenant fails authentication instead of decrypting there. Each row also stores
`key_id` (the first 8 hex chars of sha256(key)), which lets startup prove every stored
credential is still decryptable and lets a rotation find the right retired key.

Nothing here ever logs or returns plaintext; callers get a dict back and must keep it out of
responses and log lines themselves (see `redact`).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api.core.config import settings

_VERSION = "v1"
_NONCE_BYTES = 12


class CryptoError(Exception):
    """A credential cannot be encrypted or decrypted. The message never contains key material."""


def _decode_key(raw: str) -> bytes:
    value = raw.strip()
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            key = decoder(value + "=" * (-len(value) % 4))
        except (binascii.Error, ValueError):
            continue
        if len(key) == 32:
            return key
    raise CryptoError("is not base64 of exactly 32 bytes")


def _current_raw() -> str:
    # The older variable name is honoured only when the new one is empty, so setting both
    # never silently picks the stale one.
    return (settings.integrations_secret_key or "").strip() \
        or (settings.connector_encryption_key or "").strip()


def key_problem() -> str | None:
    """Why the current key is unusable, or None when it is fine. Never echoes the value."""
    raw = _current_raw()
    if not raw:
        return "not set"
    try:
        _decode_key(raw)
    except CryptoError as e:
        return str(e)
    return None


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:8]


def _current_key() -> bytes:
    problem = key_problem()
    if problem:
        raise CryptoError(f"INTEGRATIONS_SECRET_KEY is {problem}")
    return _decode_key(_current_raw())


def _old_keys() -> list[bytes]:
    out = []
    for part in (settings.integrations_old_secret_keys or "").split(","):
        if part.strip():
            try:
                out.append(_decode_key(part))
            except CryptoError:
                # A typo in a retired key must not stop the current one working; startup still
                # refuses if a stored credential needs the key that failed to parse.
                continue
    return out


def _keyring() -> dict[str, bytes]:
    ring: dict[str, bytes] = {}
    for k in _old_keys():
        ring[key_id(k)] = k
    if key_problem() is None:
        k = _current_key()
        ring[key_id(k)] = k
    return ring


def known_key_ids() -> set[str]:
    return set(_keyring())


def current_key_id() -> str | None:
    return key_id(_current_key()) if key_problem() is None else None


def _aad(tenant_id: str, connector_id: str) -> bytes:
    return f"{tenant_id}:{connector_id}".encode()


def encrypt(tenant_id: str, connector_id: str, credentials: dict) -> tuple[str, str]:
    """`(ciphertext, key_id)` for storage. Always under the current key."""
    key = _current_key()
    nonce = os.urandom(_NONCE_BYTES)
    plaintext = json.dumps(credentials, sort_keys=True, separators=(",", ":")).encode()
    sealed = AESGCM(key).encrypt(nonce, plaintext, _aad(tenant_id, connector_id))
    return f"{_VERSION}:{base64.b64encode(nonce + sealed).decode()}", key_id(key)


def decrypt(tenant_id: str, connector_id: str, ciphertext: str, stored_key_id: str | None) -> dict:
    ring = _keyring()
    key = ring.get(stored_key_id or "")
    if key is None:
        raise CryptoError("the credentials were encrypted with a key this server does not have "
                          "(check INTEGRATIONS_SECRET_KEY / INTEGRATIONS_OLD_SECRET_KEYS)")
    version, _, body = (ciphertext or "").partition(":")
    if version != _VERSION or not body:
        raise CryptoError("unrecognised credential format")
    try:
        blob = base64.b64decode(body)
        plaintext = AESGCM(key).decrypt(blob[:_NONCE_BYTES], blob[_NONCE_BYTES:],
                                        _aad(tenant_id, connector_id))
    except (InvalidTag, binascii.Error, ValueError):
        raise CryptoError("the credentials do not decrypt for this connector") from None
    return json.loads(plaintext)


def needs_rewrap(stored_key_id: str | None) -> bool:
    current = current_key_id()
    return current is not None and stored_key_id != current


def hint(credentials: dict, secret_names: list[str]) -> str | None:
    """A recognisable tail of the first long secret ("•••• a1b2"), never enough to use."""
    for name in secret_names:
        value = str(credentials.get(name) or "").strip()
        if len(value) >= 12:
            return f"•••• {value[-4:]}"
        if value:
            return "••••"
    return None


def redact(text: str, credentials: dict | None) -> str:
    """Strip every credential value (and each line of a multi-line one, like a PEM key) from a
    message before it is stored or logged. Short values are skipped: replacing "1" everywhere
    would mangle the message while protecting nothing."""
    out = str(text)
    for value in (credentials or {}).values():
        for piece in [str(value)] + str(value).splitlines():
            piece = piece.strip()
            if len(piece) >= 6 and piece in out:
                out = out.replace(piece, "***")
    return out
