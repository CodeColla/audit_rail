-- #30 — outbound webhooks. Hand-applied; there is no migration tool.
--
-- Safe to run more than once: every statement is guarded. Apply to each live database that
-- needs webhooks, BEFORE the build that uses it starts. main.py refuses to start against a
-- database that lacks these tables.
--
-- Mirrors the tables in db/schema.sql. If you change one, change the other.

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id),
    url                    text NOT NULL,
    description            text,
    signing_secret         text NOT NULL,
    event_types            text[] NOT NULL DEFAULT '{}',
    status                 text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    disabled_reason        text,
    consecutive_failures   integer NOT NULL DEFAULT 0,
    created_by_member_id   text REFERENCES tenant_members(id),
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    updated_at             iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_tenant ON webhook_endpoints (tenant_id);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id),
    endpoint_id        text NOT NULL,
    event_type         text NOT NULL,
    payload            text NOT NULL,
    status             text NOT NULL DEFAULT 'PENDING'
                       CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    attempts           integer NOT NULL DEFAULT 0,
    next_attempt_at    iso_ts NOT NULL,
    last_error         text,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    delivered_at       iso_ts,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (endpoint_id, tenant_id) REFERENCES webhook_endpoints (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_endpoint ON webhook_deliveries (endpoint_id, created_at);

CREATE TABLE IF NOT EXISTS webhook_delivery_attempts (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id),
    delivery_id        text NOT NULL,
    attempt            integer NOT NULL,
    response_status    integer,
    error              text,
    attempted_at       iso_ts NOT NULL DEFAULT now_iso(),
    FOREIGN KEY (delivery_id, tenant_id) REFERENCES webhook_deliveries (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_webhook_delivery_attempts_delivery ON webhook_delivery_attempts (delivery_id);

CREATE TABLE IF NOT EXISTS webhook_expiry_marks (
    tenant_id          text NOT NULL REFERENCES tenants(id),
    evidence_id        text NOT NULL,
    valid_until        iso_ts NOT NULL,
    fired_at           iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (evidence_id, valid_until),
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);
