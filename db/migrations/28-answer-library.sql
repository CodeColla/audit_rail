-- #28 — questionnaire answer library. Hand-applied; there is no migration tool.
--
-- Run it on a 1.1.0 database, i.e. AFTER 20, 26, 27, 30, 25 and 43 (the 1.1 order in
-- docs/deploy). Files here are named after their issue, not numbered in run order: 28 is the
-- issue number. It does not rely on 25 being re-run afterwards — it enables row-level security,
-- adds the tenant_isolation policy and grants app_rw on its own tables itself.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here. The role backfill at
-- the end must see every organisation's roles; it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/28-answer-library.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks these tables, the responses column, or RLS on the new tables.
--
-- Mirrors the tables and the responses column in db/schema.sql. If you change one, change the
-- other. The permission backfill is data only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 28-answer-library.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS answer_library_entries (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    title                 text NOT NULL,
    question_text         text NOT NULL,
    question_norm         text NOT NULL,
    response_value        text NOT NULL CHECK (response_value IN ('yes', 'partial', 'no', 'na')),
    answer_text           text,
    na_justification      text,
    status                text NOT NULL DEFAULT 'DRAFT'
                              CHECK (status IN ('DRAFT', 'APPROVED', 'RETIRED')),
    source_assessment_id  text,
    source_question_id    text,
    source_note           text,
    approved_by_user_id   text REFERENCES users(id),
    approved_at           iso_ts,
    retired_at            iso_ts,
    created_by_user_id    text REFERENCES users(id),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    updated_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT ale_na_needs_justification CHECK (response_value <> 'na' OR na_justification IS NOT NULL),
    FOREIGN KEY (source_assessment_id, tenant_id) REFERENCES assessments (id, tenant_id)
        ON DELETE SET NULL (source_assessment_id)
);
CREATE INDEX IF NOT EXISTS idx_ale_tenant_norm ON answer_library_entries (tenant_id, question_norm);

CREATE TABLE IF NOT EXISTS answer_library_controls (
    tenant_id  text NOT NULL REFERENCES tenants(id),
    entry_id   text NOT NULL,
    control_id text NOT NULL,
    PRIMARY KEY (entry_id, control_id),
    FOREIGN KEY (entry_id, tenant_id)   REFERENCES answer_library_entries (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (control_id, tenant_id) REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS answer_library_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    entry_id    text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY (entry_id, evidence_id),
    FOREIGN KEY (entry_id, tenant_id)    REFERENCES answer_library_entries (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);

ALTER TABLE responses ADD COLUMN IF NOT EXISTS answer_library_entry_id text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'responses_answer_library_entry_fk') THEN
        ALTER TABLE responses ADD CONSTRAINT responses_answer_library_entry_fk
            FOREIGN KEY (answer_library_entry_id, tenant_id)
            REFERENCES answer_library_entries (id, tenant_id)
            ON DELETE SET NULL (answer_library_entry_id);
    END IF;
END $$;

-- ── row-level security and grants (same shape as 25: ENABLE, never FORCE) ──────────────
-- 25's ALTER DEFAULT PRIVILEGES already grants app_rw on tables the owner creates later; the
-- explicit GRANT covers a database where the tables were created by a different role.

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
           ON answer_library_entries, answer_library_controls, answer_library_evidence TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['answer_library_entries', 'answer_library_controls', 'answer_library_evidence']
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

-- ── RBAC: the answer_library module on every organisation's system roles ────────────────
-- Admin and Editor: view + edit. Viewer: view. The Super Admin needs no rows (they hold every
-- permission in code). Custom roles are left alone: an admin ticks the module on the Roles
-- screen. Memberships with no role_id resolve through SYSTEM_ROLES in code and need nothing.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'answer_library', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'edit'),
               ('Editor', 'view'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
