-- #29 — policy template library, readiness report and Statement of Applicability (1.3.0).
-- Hand-applied; there is no migration tool.
--
-- Run it on a 1.2.0 database (20, 26, 27, 30, 25, 43, 28 and 48 applied). Files here are named
-- after their issue, not numbered in run order. In 1.3.0 it goes after 55. It does not rely on
-- 25 being re-run: it enables row-level security, adds the tenant_isolation policy and grants
-- app_rw on its own new table itself.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here. The role backfill at
-- the end must see every organisation's roles; it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/29-policy-templates.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks the new columns or table. It adds and changes no view.
--
-- Mirrors db/schema.sql. If you change one, change the other. The permission backfill is data
-- only and mirrors SYSTEM_ROLES in api/core/permissions.py (module `soa`).

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 29-policy-templates.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── documents: built-in template key, and the template a document was started from ──────

ALTER TABLE documents ADD COLUMN IF NOT EXISTS template_source_key text;
ALTER TABLE documents ADD COLUMN IF NOT EXISTS created_from_document_id text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'documents_created_from_fk') THEN
        ALTER TABLE documents ADD CONSTRAINT documents_created_from_fk
            FOREIGN KEY (created_from_document_id, tenant_id) REFERENCES documents (id, tenant_id)
            ON DELETE SET NULL (created_from_document_id);
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_documents_template_source
    ON documents (tenant_id, template_source_key) WHERE template_source_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_documents_created_from
    ON documents (tenant_id, created_from_document_id) WHERE created_from_document_id IS NOT NULL;

-- Each framework now has its own SoA document, so 'soa' leaves the one-per-generator rule.
-- Rebuilt only when it still has the old predicate, so a second run does nothing.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_indexes
                    WHERE schemaname = 'public' AND indexname = 'uq_one_generator_doc'
                      AND indexdef LIKE '%<> ''soa''%') THEN
        DROP INDEX IF EXISTS uq_one_generator_doc;
        CREATE UNIQUE INDEX uq_one_generator_doc ON documents (tenant_id, generator_key)
            WHERE generator_key IS NOT NULL AND generator_key <> 'soa' AND status = 'ACTIVE';
    END IF;
END $$;

-- ── clause tags for templates ───────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS policy_template_clauses (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_id text NOT NULL,
    clause_id   text NOT NULL,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (document_id, clause_id),
    FOREIGN KEY (clause_id, tenant_id) REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_ptc_clause ON policy_template_clauses (tenant_id, clause_id);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ptc_document_fk') THEN
        ALTER TABLE policy_template_clauses ADD CONSTRAINT ptc_document_fk
            FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE CASCADE;
    END IF;
END $$;

-- ── Statement of Applicability: one per framework, per-clause implementation status ──────

ALTER TABLE statements_of_applicability ADD COLUMN IF NOT EXISTS last_exported_at iso_ts;
ALTER TABLE statements_of_applicability ADD COLUMN IF NOT EXISTS last_exported_by_user_id text
    REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE applicability_statements ADD COLUMN IF NOT EXISTS implementation_status text;
ALTER TABLE applicability_statements ADD COLUMN IF NOT EXISTS updated_at iso_ts;
ALTER TABLE applicability_statements ADD COLUMN IF NOT EXISTS updated_by_user_id text
    REFERENCES users(id) ON DELETE SET NULL;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conname = 'applicability_statements_implementation_status_check') THEN
        ALTER TABLE applicability_statements ADD CONSTRAINT applicability_statements_implementation_status_check
            CHECK (implementation_status IN ('NOT_STARTED', 'PLANNED', 'PARTIAL', 'IMPLEMENTED'));
    END IF;
END $$;

-- Before 1.3.0 nothing wrote statements_of_applicability, so there should be no duplicates.
-- If a database has some anyway, stop here and say so rather than pick one silently.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM statements_of_applicability
                GROUP BY tenant_id, framework_id HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'statements_of_applicability has more than one SoA for a framework; merge them by hand, then re-run 29-policy-templates.sql';
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_soa_framework
    ON statements_of_applicability (tenant_id, framework_id);

-- ── row-level security and grants (same shape as 25/28: ENABLE, never FORCE) ────────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON policy_template_clauses TO app_rw;
    END IF;
END $$;

ALTER TABLE policy_template_clauses ENABLE ROW LEVEL SECURITY;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public'
                      AND tablename = 'policy_template_clauses' AND policyname = 'tenant_isolation') THEN
        CREATE POLICY tenant_isolation ON policy_template_clauses
            USING (tenant_id = current_tenant())
            WITH CHECK (tenant_id = current_tenant());
    END IF;
END $$;

-- ── RBAC: the soa module on every organisation's system roles ────────────────────────────
-- Admin and Editor: view + edit. Viewer: view. The Super Admin needs no rows (they hold every
-- permission in code). Custom roles are left alone: an admin ticks the module on the Roles
-- screen. Memberships with no role_id resolve through SYSTEM_ROLES in code and need nothing.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'soa', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'edit'),
               ('Editor', 'view'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
