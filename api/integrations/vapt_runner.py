"""HTTP client for the bundled VAPT runner (#69; `_docker/vapt/runner.py`, compose profile `vapt`).

The runner lives on the internal `audit-rail` network at VAPT_RUNNER_URL and is never published.
Its API:

    POST /v1/pair                 X-Pairing-Key → {"token"}      (once per organisation)
    GET  /v1/health               tool, template and database versions and dates
    POST /v1/jobs                 {"profile", "targets": [{"kind", "value"}], "label", "scope"?}
                                  → {"id", "scope"?: {"resolved", "network", "index_version"}}
    GET  /v1/jobs/{id}            {"status", "progress", "error"}
    GET  /v1/jobs/{id}/results    {"tools": {"naabu": jsonl, "nuclei": jsonl, "trivy": json},
                                   "versions": {...}}
    POST /v1/jobs/{id}/cancel
    GET  /v1/templates            CUSTOM-selectable templates, searched and paged (#93)
    GET  /v1/templates/facets     their tag, category and severity counts
    POST /v1/templates/resolve    {"scope"} → {"resolved", "network", "index_version"}, or 400

Every call is made with NO database transaction open (the callers in api.domain.vapt make sure).
The runner token is stored encrypted on the organisation's `vapt` connector (#36 crypto).
"""

from __future__ import annotations

import httpx
from sqlalchemy import select

from api.core.config import settings
from api.core.database import t
from api.integrations import crypto
from api.integrations.base import ConnectorError
from api.integrations.http import IntegrationHttp

#: Tests inject an `httpx.MockTransport` here; None means the real network.
TRANSPORT: httpx.BaseTransport | None = None
CONNECTOR_TYPE = "vapt"


class RunnerUnavailable(Exception):
    """The bundled scanner is not configured, not enabled, or did not answer. Message is safe to show."""


class ScopeRefused(RunnerUnavailable):
    """The runner answered 400 to a CUSTOM selection; the message is the runner's own reason."""


def configured() -> bool:
    return bool((settings.vapt_runner_url or "").strip())


def _http(token: str | None = None) -> IntegrationHttp:
    if not configured():
        raise RunnerUnavailable("the bundled scanner is not installed on this server "
                                "(VAPT_RUNNER_URL is not set; start the `vapt` compose profile)")
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return IntegrationHttp(settings.vapt_runner_url, mode="BUNDLED", headers=headers,
                           transport=TRANSPORT, retries=1, backoff=0.5)


def _call(method: str, path: str, *, token: str | None = None, **kw):
    try:
        with _http(token) as http:
            resp = http.request(method, path, ok=(400,), **kw)
            if resp.status_code == 400:
                # The runner words its 400s for people (an unknown template id, an excluded
                # tag); keep that instead of a bare "HTTP 400".
                body = resp.json() if resp.content else {}
                reason = str((body or {}).get("error") or "the request was refused")[:500]
                raise ScopeRefused(f"the bundled scanner refused the request: {reason}")
            return resp.json() if resp.content else {}
    except ConnectorError as e:
        raise RunnerUnavailable(f"the bundled scanner answered: {e.message}") from None
    except ValueError:
        raise RunnerUnavailable("the bundled scanner sent a response that is not JSON") from None


def pair(label: str) -> str:
    if not (settings.vapt_pairing_key or "").strip():
        raise RunnerUnavailable("VAPT_PAIRING_KEY is not set on the API, so it cannot pair with "
                                "the bundled scanner")
    out = _call("POST", "/v1/pair", json={"label": label},
                headers={"X-Pairing-Key": settings.vapt_pairing_key})
    token = (out or {}).get("token")
    if not token:
        raise RunnerUnavailable("the bundled scanner did not return a token")
    return token


def health(token: str) -> dict:
    return _call("GET", "/v1/health", token=token)


def submit(token: str, job: dict) -> dict:
    return _call("POST", "/v1/jobs", token=token, json=job)


def status(token: str, job_id: str) -> dict:
    return _call("GET", f"/v1/jobs/{job_id}", token=token)


def results(token: str, job_id: str) -> dict:
    return _call("GET", f"/v1/jobs/{job_id}/results", token=token)


def cancel(token: str, job_id: str) -> dict:
    return _call("POST", f"/v1/jobs/{job_id}/cancel", token=token)


def templates(token: str, params: dict) -> dict:
    return _call("GET", "/v1/templates", token=token, params=params)


def template_facets(token: str) -> dict:
    return _call("GET", "/v1/templates/facets", token=token)


def resolve_scope(token: str, scope: dict) -> dict:
    return _call("POST", "/v1/templates/resolve", token=token, json={"scope": scope})


def connector_row(conn, tenant_id: str) -> dict | None:
    """This organisation's bundled-VAPT connection (any status but DISCONNECTED), newest first."""
    c = t("connectors")
    row = conn.execute(select(c).where(
        c.c.tenant_id == tenant_id, c.c.connector_type == CONNECTOR_TYPE,
        c.c.status != "DISCONNECTED").order_by(c.c.created_at.desc())).mappings().first()
    return dict(row) if row else None


def token_for(conn, tenant_id: str) -> tuple[str, str]:
    """(connector_id, runner token). RunnerUnavailable if bundled VAPT is not enabled."""
    row = connector_row(conn, tenant_id)
    if row is None or row["status"] not in ("ACTIVE", "ERROR") or not row["credentials_ciphertext"]:
        raise RunnerUnavailable("bundled scanning is not enabled for this organisation — an "
                                "administrator enables it on Vulnerabilities → Scans")
    try:
        creds = crypto.decrypt(tenant_id, row["id"], row["credentials_ciphertext"],
                               row["credentials_key_id"])
    except crypto.CryptoError:
        raise RunnerUnavailable("the stored scanner token cannot be decrypted; re-enable "
                                "bundled scanning") from None
    return row["id"], creds.get("runner_token") or ""
