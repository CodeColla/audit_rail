-- #26 — outbound email outbox. Hand-applied; there is no migration tool.
--
-- Safe to run more than once: every statement is guarded. Apply to each live database that
-- needs email (dev, e2e, and prod only deliberately), BEFORE the build that uses it starts.
-- main.py refuses to start against a database that lacks this table.
--
-- Mirrors the table in db/schema.sql. If you change one, change the other.

CREATE TABLE IF NOT EXISTS email_deliveries (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    recipient   text NOT NULL,
    subject     text NOT NULL,
    body        text NOT NULL,
    template    text NOT NULL,
    entity_type text,
    entity_id   text,
    dedupe_key  text NOT NULL,
    status      text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sending', 'sent', 'failed')),
    attempts    integer NOT NULL DEFAULT 0,
    error       text,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    sent_at     iso_ts,
    UNIQUE (tenant_id, dedupe_key)
);

CREATE INDEX IF NOT EXISTS ix_email_deliveries_pending
    ON email_deliveries (created_at) WHERE status = 'pending';
