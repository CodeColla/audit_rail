-- #33 — public trust page with an optional NDA gate. Hand-applied; there is no migration tool.
--
-- Run it on a 1.2.0 database (20, 26, 27, 30, 25, 43, 28, 48 applied), as the SCHEMA OWNER (or a
-- superuser), before the 1.3.0 API starts. Recommended 1.3.0 order: 55, 29, 31, 33, 32. The
-- trust tables themselves (trust_center, trust_center_document_access) have existed since the
-- first schema and already carry row-level security from 25; this file only changes them.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/33-trust-center.sql
--
-- What it does:
--   1. trust_center.show_certifications, trust_center_document_access.access_token_hash (+ a
--      unique index on the hash).
--   2. Decision 4: drops the CHECK tcda_grant_needs_nda, which demanded an NDA signature on
--      EVERY grant, and replaces it with tcda_grant_needs_ts (a grant still needs granted_at)
--      plus the trigger tcda_nda_gate(), which demands a signature only when the organisation's
--      trust page names an NDA document.
--   3. Two SECURITY DEFINER pre-tenant lookups for the public routes, trust_center_tenant(slug)
--      and trust_access_tenant(hash), and trust_center_any_published() for the startup check
--      on TRUST_LINK_SECRET; EXECUTE for app_rw only.
--   4. The trust_center permission module on every organisation's SYSTEM roles: Admin view +
--      edit + approve, Editor view + approve, Viewer view. Custom roles are left alone.
--
-- Safe to run more than once: every statement is guarded or idempotent, and a second run
-- changes nothing. main.py refuses to start against a database that lacks the two columns or
-- the two functions.
--
-- Mirrors db/schema.sql. If you change one, change the other. The permission backfill is data
-- only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 33-trust-center.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── columns ─────────────────────────────────────────────────────────────────────────────

ALTER TABLE trust_center ADD COLUMN IF NOT EXISTS show_certifications boolean NOT NULL DEFAULT true;
ALTER TABLE trust_center_document_access ADD COLUMN IF NOT EXISTS access_token_hash text;
CREATE UNIQUE INDEX IF NOT EXISTS uq_trust_access_token
    ON trust_center_document_access (access_token_hash) WHERE access_token_hash IS NOT NULL;

-- ── decision 4: the NDA rule depends on the trust page, so it moves from a CHECK to a trigger ─

ALTER TABLE trust_center_document_access DROP CONSTRAINT IF EXISTS tcda_grant_needs_nda;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'tcda_grant_needs_ts'
                      AND conrelid = 'public.trust_center_document_access'::regclass) THEN
        ALTER TABLE trust_center_document_access ADD CONSTRAINT tcda_grant_needs_ts
            CHECK (status <> 'GRANTED' OR granted_at IS NOT NULL);
    END IF;
END $$;

-- SECURITY DEFINER: run as app_rw with no tenant scope, a plain trigger could not see the
-- trust_center row, would read "no NDA" and let the grant through. See db/schema.sql.
CREATE OR REPLACE FUNCTION tcda_nda_gate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    IF NEW.status = 'GRANTED' AND NEW.nda_signature_id IS NULL
       AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'GRANTED')
       AND EXISTS (SELECT 1 FROM trust_center tc
                    WHERE tc.id = NEW.trust_center_id AND tc.nda_document_id IS NOT NULL) THEN
        RAISE EXCEPTION 'this organisation requires a signed NDA before access is granted'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'tcda_grant_needs_nda';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_tcda_nda_gate ON trust_center_document_access;
CREATE TRIGGER trg_tcda_nda_gate BEFORE INSERT OR UPDATE ON trust_center_document_access
    FOR EACH ROW EXECUTE FUNCTION tcda_nda_gate();

-- ── pre-tenant lookups for the public routes (same pattern as signing_token_tenant) ───────

CREATE OR REPLACE FUNCTION trust_center_tenant(p_slug text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT tc.tenant_id FROM trust_center tc WHERE tc.slug = p_slug AND tc.is_published $$;

CREATE OR REPLACE FUNCTION trust_access_tenant(p_hash text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT a.tenant_id FROM trust_center_document_access a WHERE a.access_token_hash = p_hash $$;

-- #33: startup asks this before any tenant is bound, so it can refuse to run a published trust
-- page without TRUST_LINK_SECRET. One boolean across all tenants; nothing else leaves.
CREATE OR REPLACE FUNCTION trust_center_any_published() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT EXISTS (SELECT 1 FROM trust_center tc WHERE tc.is_published) $$;

-- A new function is executable by PUBLIC by default; these read RLS-protected tables as the
-- owner, so only app_rw may call them (the owner always can). scripts/init_db.py runs this file
-- after 25 on a fresh build for the same reason; 25 itself is not changed.
REVOKE EXECUTE ON FUNCTION trust_center_tenant(text), trust_access_tenant(text),
    trust_center_any_published() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT EXECUTE ON FUNCTION trust_center_tenant(text), trust_access_tenant(text),
    trust_center_any_published() TO app_rw;
    END IF;
END $$;

-- ── RBAC: the trust_center module on every organisation's system roles ──────────────────
-- The Super Admin needs no rows (they hold every permission in code). Memberships with no
-- role_id resolve through SYSTEM_ROLES in code and need nothing.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'trust_center', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'edit'), ('Admin', 'approve'),
               ('Editor', 'view'), ('Editor', 'approve'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
