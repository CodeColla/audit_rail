"""CUSTOM VAPT scan scope (#93): the handpicked Nuclei selection a scan or schedule carries.

    normalise()   the request's selection → its canonical form, or ScopeError (shape only)
    digest()      sha256 of the canonical selection; scope_key() is vapt:CUSTOM:<16 hex>
    cached()      the template catalogue proxied from the runner, kept 10 minutes

The selection is only *shaped* here. Whether a tag, category or id exists, and whether it is
safe to run, is decided by the runner against the template index baked into its image
(`_docker/vapt/runner.py`, `resolve_scope`): this process has no copy of the templates.

Two CUSTOM runs share a scope_key only when their canonical selections are identical, so the
re-scan auto-close rule (`vulnerabilities.close_not_detected`) never closes a finding because
a *different* selection did not look for it. The index version and resolved template count are
recorded beside the selection but kept out of the digest, the same way a FULL scan keeps one
scope across template updates.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time

KEYS = ("tags", "severities", "categories", "template_ids")
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_IDS = 2000
MAX_GROUPS = 200
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_TAG = re.compile(r"^[a-z0-9][a-z0-9._:+-]{0,99}$")
_CATEGORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$")
_ONE = {"tags": "tag", "categories": "category", "template_ids": "template id",
        "severities": "severity"}
CACHE_SECONDS = 600
_CACHE_MAX = 256


class ScopeError(ValueError):
    """A selection that cannot be used. The message is shown to the user."""


def normalise(raw: dict | None) -> dict:
    """The canonical selection: lower-cased tags and severities, everything de-duplicated and
    sorted (severities in severity order). Rejects anything that could never be valid, so a
    malformed id never even reaches the runner."""
    if not isinstance(raw, dict):
        raise ScopeError("a custom scan needs a template selection")
    extra = sorted(set(raw) - set(KEYS) - {"index_version", "resolved_count"})
    if extra:
        raise ScopeError(f"unknown scope fields: {', '.join(extra)}")

    def many(key: str, *, lower: bool, pattern: re.Pattern, limit: int) -> list[str]:
        vals = raw.get(key) or []
        if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
            raise ScopeError(f"{key} must be a list of strings")
        out = sorted({(v.strip().lower() if lower else v.strip()) for v in vals if v.strip()})
        if len(out) > limit:
            raise ScopeError(f"choose at most {limit} {key.replace('_', ' ')}")
        bad = [v for v in out if not pattern.match(v)]
        if bad:
            raise ScopeError(f"not a valid {_ONE[key]}: {bad[0][:60]!r}")
        return out

    tags = many("tags", lower=True, pattern=_TAG, limit=MAX_GROUPS)
    cats = many("categories", lower=False, pattern=_CATEGORY, limit=MAX_GROUPS)
    ids = many("template_ids", lower=False, pattern=_ID, limit=MAX_IDS)
    sev_in = many("severities", lower=True, pattern=re.compile(r"^[a-z]{1,20}$"), limit=len(SEVERITIES))
    bad = [s for s in sev_in if s not in SEVERITIES]
    if bad:
        raise ScopeError(f"severities must be among {', '.join(SEVERITIES)}")
    if len(tags) + len(cats) > MAX_GROUPS:
        raise ScopeError(f"choose at most {MAX_GROUPS} tags and categories together")
    sel = {"tags": tags, "severities": [s for s in SEVERITIES if s in sev_in],
           "categories": cats, "template_ids": ids}
    if not any(sel.values()):
        raise ScopeError("choose at least one template, tag, category or severity")
    return sel


def selection(scope: dict) -> dict:
    """Just the four selection lists of a stored scope (what the runner is sent)."""
    return {k: list(scope.get(k) or []) for k in KEYS}


def digest(scope: dict) -> str:
    canon = json.dumps(selection(scope), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def scope_key(scope_digest: str) -> str:
    return f"vapt:CUSTOM:{scope_digest[:16]}"


def summary(scope: dict | None) -> str:
    """One line for logs, activity detail and the scans list."""
    if not scope:
        return ""
    parts = []
    for key, one, many in (("template_ids", "template", "templates"), ("tags", "tag", "tags"),
                           ("categories", "category", "categories")):
        n = len(scope.get(key) or [])
        if n:
            parts.append(f"{n} {one if n == 1 else many}")
    if scope.get("severities"):
        parts.append("severity " + "/".join(scope["severities"]))
    return ", ".join(parts)


# ── the catalogue cache ──────────────────────────────────────────────────────────────────
# The template catalogue is the same for every organisation (one runner, one image), and it
# only changes when the image is rebuilt, so one cache serves everyone. Callers still check the
# organisation has bundled scanning enabled before answering from it.

_lock = threading.Lock()
_cache: dict[tuple, tuple[float, dict]] = {}
_version: str | None = None


def cached(key: tuple, fetch) -> dict:
    """fetch() unless an answer for `key` is under CACHE_SECONDS old. A different
    index_version in any fresh answer drops every older entry (the image was rebuilt)."""
    global _version
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    data = fetch()
    with _lock:
        version = (data or {}).get("index_version")
        if version != _version:
            _cache.clear()
            _version = version
        if len(_cache) >= _CACHE_MAX:
            _cache.pop(min(_cache, key=lambda k: _cache[k][0]))
        _cache[key] = (now, data)
    return data


def clear_cache() -> None:
    global _version
    with _lock:
        _cache.clear()
        _version = None
