"""
SQLAlchemy Core over the canonical schema in db/schema.sql (PostgreSQL).

There are no ORM models on purpose: the DDL is the single source of truth, and
the reflected `metadata` gives typed Table objects for Core queries.

Row-level security (issue #25): every transaction the engine begins sets
`audit_rail.tenant_id` from the current tenant scope, with set_config(..., true) so the
value is transaction-local and never leaks to the next checkout of the pool. With no scope
the value is '' and the policies match no rows, so a missing scope fails closed.

Postgres runs via docker-compose.yml on host port 5434 (Probo holds 5432,
emp_erp_mcp holds 5433).
"""

from __future__ import annotations

import contextlib
import contextvars
from typing import Iterator

from sqlalchemy import MetaData, create_engine, event, text

from api.core.config import settings

DATABASE_URL = settings.database_url

engine = create_engine(
    DATABASE_URL,
    echo=False,
    pool_pre_ping=True,   # transparently recycle connections dropped by the server
    pool_size=5,
    max_overflow=10,
)

# Owner connection, for test setup/inspection only. The running API must use `engine` (app_rw).
# The owner is exempt from RLS (policies are ENABLE, not FORCE), so tests that seed or read
# rows directly can do so without a tenant scope. Falls back to the app URL when unset.
_OWNER_URL = settings.database_owner_url or DATABASE_URL
owner_engine = engine if _OWNER_URL == DATABASE_URL else create_engine(
    _OWNER_URL,
    echo=False,
    pool_pre_ping=True,
    pool_size=5,
    max_overflow=10,
)

metadata = MetaData()


class _Scope:
    """One mutable tenant slot. Mutable on purpose: sync dependencies and handlers run in
    worker threads with copied contexts, so setting a bare ContextVar in a dependency would
    not reach the handler's connection. Mutating the shared object does."""
    __slots__ = ("tenant_id",)

    def __init__(self, tenant_id: str | None = None) -> None:
        self.tenant_id = tenant_id


_scope: contextvars.ContextVar[_Scope | None] = contextvars.ContextVar("tenant_scope", default=None)


def current_tenant_id() -> str | None:
    s = _scope.get()
    return s.tenant_id if s is not None else None


def set_request_tenant(tenant_id: str | None) -> None:
    """Bind the tenant for the rest of the current request. Called once the token or the
    public token row has proven which tenant the caller belongs to."""
    s = _scope.get()
    if s is None:
        raise RuntimeError("set_request_tenant called outside a request/tenant scope")
    s.tenant_id = tenant_id


@contextlib.contextmanager
def tenant_scope(tenant_id: str | None) -> Iterator[None]:
    """Run a block as one tenant (scheduler, signup, logging). Restores the previous scope."""
    token = _scope.set(_Scope(tenant_id))
    try:
        yield
    finally:
        _scope.reset(token)


class TenantScopeMiddleware:
    """Pure ASGI middleware: gives every HTTP request its own empty tenant slot."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = _scope.set(_Scope())
        try:
            await self.app(scope, receive, send)
        finally:
            _scope.reset(token)


def bind_tenant_in_transaction(conn, tenant_id: str) -> None:
    """Set the tenant for the transaction `conn` is already in. The begin hook only runs when
    a transaction starts, so a function that creates a new tenant mid-transaction needs this."""
    conn.execute(text("SELECT set_config('audit_rail.tenant_id', :t, true)"), {"t": tenant_id})


@event.listens_for(engine, "begin")
def _apply_tenant(conn) -> None:
    conn.execute(text("SELECT set_config('audit_rail.tenant_id', :t, true)"),
                 {"t": current_tenant_id() or ""})


def reflect_schema() -> None:
    """Load table definitions from the live DB (called once at startup)."""
    metadata.clear()
    metadata.reflect(bind=engine)


def t(name: str):
    """Reflected Table accessor: t('controls'), t('questions'), ..."""
    return metadata.tables[name]


def get_conn():
    with engine.connect() as conn:
        yield conn
