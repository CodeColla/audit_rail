-- #32 — access review campaigns, CSV first. Hand-applied; there is no migration tool.
--
-- The five access-review tables and the append-only decisions trigger already exist in every
-- 1.2.0 database (db/schema.sql M14). This adds only what the campaign workflow needs on top:
--
--   access_review_campaigns.due_at, .owner_person_id
--   access_review_entries.account_name, .revocation_actioned_at,
--                         .revocation_actioned_by_person_id, .revocation_note
--
-- plus the RBAC rows for the new `access_reviews` module on every organisation's system roles,
-- and it re-asserts row-level security and the app_rw grants on the five tables.
--
-- Run it on a 1.2.0 database, after 25 (the 1.3.0 deploy checklist gives the full order).
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here: the role backfill must
-- see every organisation's roles, so it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/32-access-reviews.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks the new columns.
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
        RAISE EXCEPTION 'run 32-access-reviews.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── columns ─────────────────────────────────────────────────────────────────────────────

ALTER TABLE access_review_campaigns ADD COLUMN IF NOT EXISTS due_at iso_ts;
ALTER TABLE access_review_campaigns ADD COLUMN IF NOT EXISTS owner_person_id text;
ALTER TABLE access_review_entries ADD COLUMN IF NOT EXISTS account_name text;
ALTER TABLE access_review_entries ADD COLUMN IF NOT EXISTS revocation_actioned_at iso_ts;
ALTER TABLE access_review_entries ADD COLUMN IF NOT EXISTS revocation_actioned_by_person_id text;
ALTER TABLE access_review_entries ADD COLUMN IF NOT EXISTS revocation_note text;
-- Insertion order for the append-only history (decided_at is second-resolution). Existing rows
-- are numbered when the column is added; the immutable-update trigger does not fire on ADD COLUMN.
ALTER TABLE access_review_decisions ADD COLUMN IF NOT EXISTS seq bigserial NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'arc_owner_fk') THEN
        ALTER TABLE access_review_campaigns ADD CONSTRAINT arc_owner_fk
            FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id)
            ON DELETE SET NULL (owner_person_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'are_actioned_by_fk') THEN
        ALTER TABLE access_review_entries ADD CONSTRAINT are_actioned_by_fk
            FOREIGN KEY (revocation_actioned_by_person_id, tenant_id) REFERENCES people (id, tenant_id)
            ON DELETE RESTRICT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'are_actioned_needs_revoke') THEN
        ALTER TABLE access_review_entries ADD CONSTRAINT are_actioned_needs_revoke
            CHECK (revocation_actioned_at IS NULL
                   OR (decision = 'REVOKE' AND revocation_actioned_by_person_id IS NOT NULL));
    END IF;
END $$;

-- ── row-level security and grants (same shape as 25: ENABLE, never FORCE) ──────────────
-- The tables already have both on a database built from db/schema.sql or upgraded with 25.
-- Re-asserted so this file alone leaves them right, whatever role created them.

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
           ON access_review_campaigns, access_review_sources, access_review_entries,
              access_review_entry_flags, access_review_decisions TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE access_review_decisions_seq_seq TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['access_review_campaigns', 'access_review_sources', 'access_review_entries',
                           'access_review_entry_flags', 'access_review_decisions']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r);
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public'
                      AND tablename = r AND policyname = 'tenant_isolation') THEN
      EXECUTE format($f$CREATE POLICY tenant_isolation ON %I
                        USING (tenant_id = current_tenant())
                        WITH CHECK (tenant_id = current_tenant())$f$, r);
    END IF;
  END LOOP;
END $$;

-- ── RBAC: the access_reviews module on every organisation's system roles ────────────────
-- Admin: view, add, edit, delete. Editor: view, add, edit. Viewer: view. The Super Admin needs
-- no rows (they hold every permission in code). Custom roles are left alone: an admin ticks the
-- module on the Roles screen. Memberships with no role_id resolve through SYSTEM_ROLES in code.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'access_reviews', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Editor', 'view'), ('Editor', 'add'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
