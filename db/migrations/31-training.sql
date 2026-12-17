-- #31 — training and security awareness. Hand-applied; there is no migration tool.
--
-- Run it on a 1.2.0 database (after 48). Files here are named after their issue, not numbered in
-- run order. It adds columns to two tables that already exist (trainings, training_assignments)
-- and creates no table and changes no view. It re-asserts row-level security, the
-- tenant_isolation policy and app_rw's grants on both tables itself, so it does not rely on 25
-- being re-run afterwards.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here. The role backfill at
-- the end must see every organisation's roles; it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/31-training.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks these columns.
--
-- Mirrors the trainings / training_assignments columns in db/schema.sql. If you change one,
-- change the other. The permission backfill is data only and mirrors SYSTEM_ROLES in
-- api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 31-training.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── columns ─────────────────────────────────────────────────────────────────────────────

-- Checked against the catalog rather than ADD COLUMN IF NOT EXISTS, so a rerun is silent
-- (no NOTICE per column) and the output of a real run shows only what changed.
DO $$ DECLARE c record; BEGIN
  FOR c IN SELECT * FROM (VALUES
      ('trainings', 'content_url'), ('trainings', 'content_file_id'),
      ('training_assignments', 'completion_note'),
      ('training_assignments', 'completed_by_user_id'),
      ('training_assignments', 'waive_note'),
      ('training_assignments', 'assigned_by_user_id')) AS v(tbl, col)
  LOOP
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = c.tbl AND column_name = c.col) THEN
      EXECUTE format('ALTER TABLE %I ADD COLUMN %I text', c.tbl, c.col);
    END IF;
  END LOOP;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'trainings_content_url_http') THEN
        ALTER TABLE trainings ADD CONSTRAINT trainings_content_url_http
            CHECK (content_url ~* '^https?://');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'trainings_content_file_fk') THEN
        ALTER TABLE trainings ADD CONSTRAINT trainings_content_file_fk
            FOREIGN KEY (content_file_id, tenant_id) REFERENCES files (id, tenant_id)
            ON DELETE SET NULL (content_file_id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'training_assignments_completed_by_user_id_fkey') THEN
        ALTER TABLE training_assignments ADD CONSTRAINT training_assignments_completed_by_user_id_fkey
            FOREIGN KEY (completed_by_user_id) REFERENCES users (id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'training_assignments_assigned_by_user_id_fkey') THEN
        ALTER TABLE training_assignments ADD CONSTRAINT training_assignments_assigned_by_user_id_fkey
            FOREIGN KEY (assigned_by_user_id) REFERENCES users (id);
    END IF;
END $$;

DO $$ BEGIN
    IF to_regclass('public.ix_ta_person') IS NULL THEN
        CREATE INDEX ix_ta_person ON training_assignments (tenant_id, person_id);
    END IF;
END $$;

-- ── row-level security and grants (same shape as 25: ENABLE, never FORCE) ──────────────
-- Both tables already have this on any database built from schema.sql or migrated by 25; it is
-- re-asserted so this file alone leaves them protected.

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON trainings, training_assignments TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['trainings', 'training_assignments']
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

-- ── RBAC: the training module on every organisation's system roles ──────────────────────
-- Admin: view, add, edit, delete. Editor: view, add, edit. Viewer: view. The Super Admin needs no
-- rows (they hold every permission in code). Custom roles are left alone: an admin ticks the
-- module on the Roles screen. Memberships with no role_id resolve through SYSTEM_ROLES in code.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'training', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Editor', 'view'), ('Editor', 'add'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
