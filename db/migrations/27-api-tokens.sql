-- #27 — scoped API tokens. Hand-applied; there is no migration tool.
--
-- Safe to run more than once: every statement is guarded. Apply to each live database that
-- needs it BEFORE the build that uses it starts. main.py refuses to start against a database
-- that lacks these tables.
--
-- Mirrors the tables in db/schema.sql. If you change one, change the other.

CREATE TABLE IF NOT EXISTS api_tokens (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name               text NOT NULL,
    token_prefix       text NOT NULL UNIQUE,
    token_hash         text NOT NULL,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    actor_user_id      text REFERENCES users(id) ON DELETE SET NULL,
    expires_at         iso_ts,
    revoked_at         iso_ts,
    last_used_at       iso_ts,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);
CREATE INDEX IF NOT EXISTS ix_api_tokens_tenant ON api_tokens (tenant_id);

CREATE TABLE IF NOT EXISTS api_token_permissions (
    token_id text NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    module   text NOT NULL,
    action   text NOT NULL,
    PRIMARY KEY (token_id, module, action)
);
