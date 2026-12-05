-- #25 — row-level security: the app connects as a NON-OWNER role, `app_rw`.
--
-- Hand-applied; there is no migration tool. Idempotent: every statement can run twice.
-- Run it as the schema OWNER (or a superuser), against each live database that needs it, AFTER
-- the table-creating migrations (20, 26, 27, 30) so the new tables are covered:
--
--     psql "$OWNER_URL" -f db/migrations/25-row-level-security.sql
--
-- Then set the login password OUT OF BAND (never in this file or in git):
--
--     ALTER ROLE app_rw PASSWORD '<generated secret>';
--
-- and point DATABASE_URL at app_rw. DATABASE_OWNER_URL stays on the owner for scripts/init_db.
-- main.py refuses to start if the API connects as a table owner, a superuser or a BYPASSRLS
-- role, or if any tenant table lacks RLS.
--
-- The definer functions below rely on the owner NOT being forced: never add FORCE ROW LEVEL
-- SECURITY to a tenant table while they exist.
--
-- Mirrors the functions in db/schema.sql (RLS section). If you change one, change the other.

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        CREATE ROLE app_rw LOGIN;   -- no password here: the operator sets it
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO app_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_rw;
-- Tables and sequences created later by the owner (future migrations) get the same grants.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO app_rw;

CREATE OR REPLACE FUNCTION current_tenant() RETURNS text LANGUAGE sql STABLE AS $$
    SELECT nullif(current_setting('audit_rail.tenant_id', true), '') $$;
GRANT EXECUTE ON FUNCTION current_tenant() TO app_rw;

CREATE OR REPLACE FUNCTION auth_memberships(p_user text)
RETURNS TABLE (tenant_id text, role text, tenant_name text, super_admin_user_id text,
               created_at iso_ts, id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT m.tenant_id, m.role, tn.name, tn.super_admin_user_id, m.created_at, m.id
      FROM tenant_members m JOIN tenants tn ON tn.id = m.tenant_id
     WHERE m.user_id = p_user
     ORDER BY m.created_at, m.id $$;

CREATE OR REPLACE FUNCTION signing_token_tenant(p_hash text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT st.tenant_id FROM signing_tokens st WHERE st.token_hash = p_hash $$;

CREATE OR REPLACE FUNCTION invite_token_tenant(p_hash text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT ui.tenant_id FROM user_invites ui WHERE ui.token_hash = p_hash $$;


CREATE OR REPLACE FUNCTION api_token_tenant(p_prefix text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT at.tenant_id FROM api_tokens at WHERE at.token_prefix = p_prefix $$;

-- A new function is executable by PUBLIC by default. These four are SECURITY DEFINER and read
-- RLS-protected tables, so only app_rw may call them (the owner always can).
REVOKE EXECUTE ON FUNCTION auth_memberships(text), signing_token_tenant(text),
                           invite_token_tenant(text), api_token_tenant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_memberships(text), signing_token_tenant(text),
                          invite_token_tenant(text), api_token_tenant(text) TO app_rw;

-- Row-level security on EVERY table that has a tenant_id, including tables added after
-- db/schema.sql was first loaded (email_deliveries, api_tokens, webhooks, ...). schema.sql does
-- this for a fresh build; a long-lived database needs it here, or main.py's startup check
-- refuses to start ("tenant tables have no row-level security"). ENABLE, never FORCE (see top).
-- Idempotent. Run this file AFTER the migrations that create tables (20, 26, 27, 30).
DO $$ DECLARE r record; BEGIN
  FOR r IN
    SELECT c.relname FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
     WHERE n.nspname = 'public' AND c.relkind = 'r'
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.relname);
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public'
                      AND tablename = r.relname AND policyname = 'tenant_isolation') THEN
      EXECUTE format($f$CREATE POLICY tenant_isolation ON %I
                        USING (tenant_id = current_tenant())
                        WITH CHECK (tenant_id = current_tenant())$f$, r.relname);
    END IF;
  END LOOP;
END $$;
