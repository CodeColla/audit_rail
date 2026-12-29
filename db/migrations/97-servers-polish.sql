-- #97 — Servers & Control tests polish: a manual Server / Workstation tag on enrolled hosts, and
-- the bundled Fleet's sync every 15 minutes instead of daily. Hand-applied; there is no
-- migration tool.
--
-- Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order (96, 91, 86, 85, 87, 93, 97,
-- 95, 92), before the 1.6.0 API starts. It depends only on 36-integrations.sql (integration_hosts,
-- connectors) and 56-fleet-agent.sql (the BUNDLED connector mode). It refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/97-servers-polish.sql
--
-- What it does:
--   1. integration_hosts + host_kind_override (text, NULL or one of the five host kinds). A
--      separate column because every sync overwrites host_kind with the connector's own guess;
--      the effective kind is coalesce(host_kind_override, host_kind).
--   2. DATA: the bundled Fleet connector syncs every 15 minutes. Only rows still on the old
--      1440-minute default change; an interval someone chose by hand is left alone, and an
--      external Fleet keeps whatever it has.
--
-- No new table, view, function, grant or permission: integration_hosts keeps the ENABLE + FORCE
-- row-level security and tenant_isolation policy from 36, which cover the new column.
--
-- Safe to run more than once: the column is added only if missing, and the UPDATE matches
-- nothing the second time. main.py refuses to start against a database that lacks
-- integration_hosts.host_kind_override.
--
-- Mirrors the "1.6.0 #97" section of db/schema.sql and its `-- [1.6.0 #97]` line in
-- integration_hosts. If you change one, change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'integration_hosts'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 97-servers-polish.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.integration_hosts') IS NULL OR to_regclass('public.connectors') IS NULL THEN
        RAISE EXCEPTION 'run 97-servers-polish.sql on a 1.5.0 database: apply 36-integrations.sql first';
    END IF;
END $$;

-- ── 1. the manual host kind ─────────────────────────────────────────────────────────────

ALTER TABLE integration_hosts ADD COLUMN IF NOT EXISTS host_kind_override text
    CHECK (host_kind_override IS NULL OR host_kind_override IN
           ('SERVER', 'WORKSTATION', 'NETWORK_DEVICE', 'CONTAINER_HOST', 'OTHER'));

-- ── 2. data: the bundled Fleet syncs every 15 minutes ───────────────────────────────────

UPDATE connectors SET sync_interval_minutes = 15
 WHERE connector_type = 'fleet' AND mode = 'BUNDLED' AND sync_interval_minutes = 1440;
