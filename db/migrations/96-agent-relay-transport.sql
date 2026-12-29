-- #96 — the agent relay: agents report in over the site's own 443. Hand-applied; there is no
-- migration tool.
--
-- Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order (96, 91, 86, 85, 87, 93, 97, 95, 92).
-- It needs 56-fleet-agent.sql (1.4.0) first: it alters agent_enrollments.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/96-agent-relay-transport.sql
--
-- What it does: four columns on agent_enrollments, recording how each package reaches Fleet.
--   transport  MAIN_SITE (through the site's own 443 and the API's agent relay) or AGENT_PORT
--              (the dedicated 8443 gateway).
--   fleet_url  the URL baked into the package (NULL on rows built before 1.6.0: they used the
--              bundled connector's server_url, the 8443 one).
--   ca_mode    what the package trusts: INTERNAL (AuditRail's agent CA, the gateway's), SYSTEM
--              (the CA bundle shipped inside the agent) or CUSTOM (an uploaded company CA).
--   ca_sha256  SHA-256 of the CA certificate(s) baked in (NULL for SYSTEM).
-- The defaults describe every existing row truthfully: all of them were 8443 packages that trust
-- the internal CA. The API writes MAIN_SITE explicitly for new ones.
--
-- No new table: the FORCE row-level security and tenant_isolation policy agent_enrollments already
-- has cover the new columns. No grant changes (app_rw's table grants include new columns).
--
-- Safe to run more than once: a second run changes nothing. main.py refuses to start against a
-- database that lacks these columns.
--
-- Mirrors db/schema.sql (agent_enrollments, the lines tagged [1.6.0 #96]). If you change one,
-- change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'agent_enrollments'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 96-agent-relay-transport.sql as the schema owner: % does not own agent_enrollments', current_user;
    END IF;
END $$;

ALTER TABLE agent_enrollments
    ADD COLUMN IF NOT EXISTS transport text NOT NULL DEFAULT 'AGENT_PORT'
        CHECK (transport IN ('MAIN_SITE', 'AGENT_PORT')),
    ADD COLUMN IF NOT EXISTS fleet_url text,
    ADD COLUMN IF NOT EXISTS ca_mode text NOT NULL DEFAULT 'INTERNAL'
        CHECK (ca_mode IN ('INTERNAL', 'SYSTEM', 'CUSTOM')),
    ADD COLUMN IF NOT EXISTS ca_sha256 text;
