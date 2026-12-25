"""The contract every connector codes against (#36). Frozen at the Wave 1 boundary: #56, #69
and #70 add connectors against these names, so change them only with all three in view.

A connector is a class with `test(ctx)` and `sync(ctx)`. It never touches the database: it
calls the `ctx.emit_*` / `upsert_host` / `record_check` methods, which buffer in memory, and
the engine writes them in short tenant-scoped transactions between HTTP calls. That is what
keeps a slow API from holding a database transaction (and its locks) open.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Iterable

if TYPE_CHECKING:
    from api.integrations.http import IntegrationHttp

#: `connector_sync_errors.kind`, mirrored from its CHECK constraint.
ERROR_KINDS = ("AUTH", "NETWORK", "TLS", "TIMEOUT", "RATE_LIMIT", "HTTP", "PARSE", "CONFIG",
               "INTERNAL")
HOST_KINDS = ("SERVER", "WORKSTATION", "NETWORK_DEVICE", "CONTAINER_HOST", "OTHER")
HOST_STATUSES = ("ONLINE", "OFFLINE", "NEVER_SEEN", "REMOVED")
CHECK_CATEGORIES = ("CIS", "PATCH", "AV", "USERS", "FIM", "PORTS", "LOGINS", "MONITORING", "OTHER")
CHECK_RESULTS = ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE")


class ConnectorError(Exception):
    """A failure the connector understands. `message` is stored and shown to admins, so it must
    already be free of secrets; the engine redacts credential values from it regardless."""

    def __init__(self, kind: str, message: str, *, http_status: int | None = None,
                 endpoint: str | None = None):
        if kind not in ERROR_KINDS:
            kind = "INTERNAL"
        super().__init__(message)
        self.kind, self.message = kind, message
        self.http_status, self.endpoint = http_status, endpoint


@dataclass
class TestResult:
    ok: bool
    message: str
    details: dict = field(default_factory=dict)

    __test__ = False      # not a pytest test class, despite the name


@dataclass
class EmittedEvidence:
    key: str
    payload: Any
    summary: dict | None
    source_ref: str | None


@dataclass
class EmittedHost:
    external_id: str
    values: dict


@dataclass
class EmittedCheck:
    host_external_id: str
    check_key: str
    check_name: str
    category: str
    result: str
    detail: dict | None


@dataclass
class SyncError:
    kind: str
    message: str
    http_status: int | None = None
    endpoint: str | None = None


class SyncContext:
    """What a connector sees during `test` and `sync`.

    - `connector`: the row's non-secret fields (id, tenant_id, name, mode, base_url, config).
    - `credentials`: the decrypted secrets. Never log them, never put them in a payload.
    - `http`: an `IntegrationHttp` already bound to base_url, TLS options and the SSRF guard.
    - `log`: a loguru logger bound to the connector; messages pass through `redact`.
    """

    def __init__(self, *, connector: dict, credentials: dict, http: "IntegrationHttp | None",
                 log, flush: Callable[["SyncContext"], None] | None = None,
                 batch_size: int = 200):
        self.connector = connector
        self.config: dict = dict(connector.get("config") or {})
        self.credentials = credentials
        self.http = http
        self.log = log
        self._flush = flush
        self._batch = batch_size
        self.objects: list[tuple[str, str, str | None, Any]] = []
        self.evidence: list[EmittedEvidence] = []
        self.hosts: list[EmittedHost] = []
        self.checks: list[EmittedCheck] = []
        self.errors: list[SyncError] = []

    # ── emitters ────────────────────────────────────────────────────────────────────────

    def emit_object(self, object_type: str, external_id: str | int, payload: Any, *,
                    display_name: str | None = None) -> None:
        """An inventory record (a GitHub member, a repo). Re-emitting an unchanged payload only
        moves `last_seen_at`; objects of a type not seen in a successful sync are marked gone."""
        self.objects.append((object_type, str(external_id), display_name, payload))
        self._maybe_flush()

    def emit_evidence(self, key: str, payload: Any, *, summary: dict | None = None,
                      source_ref: str | None = None) -> None:
        """One artifact per `(connector, key)`. `payload` is hashed, so it must be
        deterministic: no timestamps, sorted lists. `summary` is shown in the UI, not hashed."""
        self.evidence.append(EmittedEvidence(key, payload, summary, source_ref))

    def upsert_host(self, external_id: str | int, *, hostname: str | None = None,
                    ip_addresses: Iterable[str] = (), host_kind: str = "SERVER",
                    os_name: str | None = None, os_version: str | None = None,
                    platform: str | None = None, agent_name: str | None = None,
                    agent_version: str | None = None, status: str = "NEVER_SEEN",
                    last_seen_at: str | None = None) -> None:
        if host_kind not in HOST_KINDS:
            host_kind = "OTHER"
        if status not in HOST_STATUSES:
            status = "NEVER_SEEN"
        self.hosts.append(EmittedHost(str(external_id), {
            "hostname": hostname, "ip_addresses": sorted({str(i) for i in ip_addresses if i}),
            "host_kind": host_kind, "os_name": os_name, "os_version": os_version,
            "platform": platform, "agent_name": agent_name, "agent_version": agent_version,
            "status": status, "last_seen_at": last_seen_at}))
        self._maybe_flush()

    def record_check(self, host_external_id: str | int, check_key: str, check_name: str,
                     result: str, *, category: str = "OTHER", detail: dict | None = None) -> None:
        """A posture check on a host already passed to `upsert_host` in this sync."""
        if result not in CHECK_RESULTS:
            result = "UNKNOWN"
        if category not in CHECK_CATEGORIES:
            category = "OTHER"
        self.checks.append(EmittedCheck(str(host_external_id), check_key, check_name, category,
                                        result, detail))
        self._maybe_flush()

    def error(self, kind: str, message: str, *, http_status: int | None = None,
              endpoint: str | None = None) -> None:
        """A non-fatal problem: the sync carries on and finishes PARTIAL. Raise
        `ConnectorError` instead when nothing useful can follow."""
        self.errors.append(SyncError(kind if kind in ERROR_KINDS else "INTERNAL", message,
                                     http_status, endpoint))

    # ── engine plumbing ─────────────────────────────────────────────────────────────────

    def _maybe_flush(self) -> None:
        pending = len(self.objects) + len(self.hosts) + len(self.checks)
        if self._flush is not None and pending >= self._batch:
            self._flush(self)


class BaseConnector:
    """Subclass and override `test` and `sync`. One instance per run; no state survives."""

    def validate(self, *, config: dict, credentials: dict, creating: bool) -> list[str]:
        """Extra field rules beyond `required` (e.g. "a token OR an app key"). Return messages."""
        return []

    def test(self, ctx: SyncContext) -> TestResult:
        raise NotImplementedError

    def sync(self, ctx: SyncContext) -> None:
        raise NotImplementedError
