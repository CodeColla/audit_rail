"""Scoped API tokens (#27) — token format and hashing only.

Resolution (lookup, expiry, revocation, permissions) lives in api/core/auth.py and
api/core/permissions.py, next to the session path they must stay consistent with. This module
imports nothing from them, so both can import it without a cycle.

A token is `ar_live_<43 url-safe chars>`. The first PREFIX_LEN characters are stored in clear
as the lookup key; the full value is stored only as an HMAC.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from api.core.config import settings

TOKEN_PREFIX = "ar_live_"
PREFIX_LEN = 16          # "ar_live_" + 8 random characters; unique per token


def looks_like_api_token(raw: str) -> bool:
    # JWTs start with "eyJ", so this cannot be mistaken for a session token.
    return raw.startswith(TOKEN_PREFIX)


def generate() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def prefix_of(raw: str) -> str:
    return raw[:PREFIX_LEN]


def hash_token(raw: str) -> str:
    # A key of its own, derived from JWT_SECRET under a purpose label, so a token hash can never
    # be checked against a JWT signature (or the reverse) even though they share a root secret.
    # Consequence: rotating JWT_SECRET also invalidates every API token.
    key = hmac.new(settings.jwt_secret.encode(), b"audit-rail:api-token-hash:v1",
                   hashlib.sha256).digest()
    return hmac.new(key, raw.encode(), hashlib.sha256).hexdigest()
