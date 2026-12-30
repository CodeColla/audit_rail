-- #87 — versioned network architecture diagrams: a DIAGRAM document type and format in
-- Documents, browser-exported PNG/SVG snapshots pinned to the scene they were drawn from,
-- version labels, and links from a document to assets and SoA clauses. Hand-applied; there is
-- no migration tool.
--
-- Run it on a 1.5.0 database, as the SCHEMA OWNER (or a superuser), in the 1.6.0 order
-- (96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92) before the 1.6.0 API starts. It depends
-- on none of the other 1.6.0 files. It refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/87-network-diagrams.sql
--
-- What it does:
--   1. Widens documents.document_type and document_versions.content_format to allow 'DIAGRAM',
--      keeping every existing value. Both CHECKs have Postgres-generated names and were never
--      widened before, so they are found through pg_constraint by their definition, not by an
--      assumed name, and re-created under the name a fresh db/schema.sql build gives them.
--   2. Four new tenant tables: document_version_snapshots, document_version_labels,
--      asset_documents and soa_clause_documents, with their indexes.
--   3. Two trigger functions, dv_snapshot_freeze() and dv_label_freeze(), which make a
--      PUBLISHED or SUPERSEDED version's snapshot and label as immutable as its content. The
--      shared freeze_published_version() is not replaced.
--   4. Grants for app_rw (tables, and any sequence they own: none), ENABLE + FORCE row-level
--      security and a tenant_isolation policy on every new table, so it does not rely on 25
--      being re-run afterwards. FORCE is safe: no SECURITY DEFINER function reads these tables.
--
-- It alters no other table, adds no view, no SECURITY DEFINER function and no permission:
-- diagrams reuse the documents module, asset links assets.edit, SoA links soa.edit. files.purpose
-- is not widened: the PNG is stored as DOC_IMAGE and the SVG as GENERIC.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks these tables.
--
-- Mirrors the "1.6.0 #87" section of db/schema.sql (and the two CHECKs tagged
-- "[1.6.0 #87 widens]"). If you change one, change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'documents'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 87-network-diagrams.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.statements_of_applicability') IS NULL
       OR to_regclass('public.vendor_questionnaires') IS NULL THEN
        RAISE EXCEPTION 'run 87-network-diagrams.sql on a 1.5.0 database: apply the 1.2.0-1.5.0 migrations first';
    END IF;
END $$;

-- ── CHECK widening: documents.document_type and document_versions.content_format ─────────
-- Replaced only when no CHECK on the column already allows 'DIAGRAM', so a rerun is silent.
-- Every CHECK whose definition is the column's value list is dropped first, whatever it is
-- called; a database without one gets one here too.

DO $$
DECLARE c record;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.documents'::regclass AND contype = 'c'
                      AND pg_get_constraintdef(oid) LIKE '%(document_type = ANY%'
                      AND pg_get_constraintdef(oid) LIKE '%''DIAGRAM''%') THEN
        FOR c IN SELECT conname FROM pg_constraint
                  WHERE conrelid = 'public.documents'::regclass AND contype = 'c'
                    AND pg_get_constraintdef(oid) LIKE '%(document_type = ANY%'
        LOOP
            EXECUTE format('ALTER TABLE documents DROP CONSTRAINT %I', c.conname);
        END LOOP;
        ALTER TABLE documents ADD CONSTRAINT documents_document_type_check
            CHECK (document_type IN ('GOVERNANCE', 'POLICY', 'PROCEDURE', 'PLAN',
                                     'REGISTER', 'RECORD', 'REPORT', 'TEMPLATE', 'SOA',
                                     'DIAGRAM'));
    END IF;
END $$;

DO $$
DECLARE c record;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.document_versions'::regclass AND contype = 'c'
                      AND pg_get_constraintdef(oid) LIKE '%(content_format = ANY%'
                      AND pg_get_constraintdef(oid) LIKE '%''DIAGRAM''%') THEN
        FOR c IN SELECT conname FROM pg_constraint
                  WHERE conrelid = 'public.document_versions'::regclass AND contype = 'c'
                    AND pg_get_constraintdef(oid) LIKE '%(content_format = ANY%'
        LOOP
            EXECUTE format('ALTER TABLE document_versions DROP CONSTRAINT %I', c.conname);
        END LOOP;
        ALTER TABLE document_versions ADD CONSTRAINT document_versions_content_format_check
            CHECK (content_format IN ('MARKDOWN', 'HTML', 'SHEET', 'DIAGRAM'));
    END IF;
END $$;

-- ── tables, indexes, trigger functions ──────────────────────────────────────────────────

-- PNG is a DOC_IMAGE file, so image_resolver embeds it in the PDF and DOCX. SVG is GENERIC and
-- only ever served as an attachment: it is markup that can carry script.
DO $$ BEGIN
    IF to_regclass('public.document_version_snapshots') IS NULL THEN
        CREATE TABLE document_version_snapshots (
            id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
            tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            document_version_id text NOT NULL,
            format              text NOT NULL CHECK (format IN ('PNG', 'SVG')),
            file_id             text NOT NULL,
            sha256              text NOT NULL,
            width               integer CHECK (width > 0),
            height              integer CHECK (height > 0),
            content_sha256      text NOT NULL,
            created_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
            created_at          iso_ts NOT NULL DEFAULT now_iso(),
            UNIQUE (document_version_id, format),
            CONSTRAINT dvs_version_fk FOREIGN KEY (document_version_id, tenant_id)
                REFERENCES document_versions (id, tenant_id) ON DELETE CASCADE,
            CONSTRAINT dvs_file_fk FOREIGN KEY (file_id, tenant_id)
                REFERENCES files (id, tenant_id) ON DELETE RESTRICT
        );
    END IF;
END $$;

-- "v1.0 — Production LAN 2026": a human name for a version, beside the generated major.minor.
DO $$ BEGIN
    IF to_regclass('public.document_version_labels') IS NULL THEN
        CREATE TABLE document_version_labels (
            document_version_id text PRIMARY KEY,
            tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            label               text NOT NULL CHECK (length(btrim(label)) > 0 AND length(label) <= 80),
            updated_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
            updated_at          iso_ts NOT NULL DEFAULT now_iso(),
            CONSTRAINT dvl_version_fk FOREIGN KEY (document_version_id, tenant_id)
                REFERENCES document_versions (id, tenant_id) ON DELETE CASCADE
        );
    END IF;
END $$;

-- Any document, not only diagrams, can support an asset or an SoA clause. Both sides CASCADE,
-- so neither a document delete nor an asset delete is blocked by a link.
DO $$ BEGIN
    IF to_regclass('public.asset_documents') IS NULL THEN
        CREATE TABLE asset_documents (
            tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            asset_id           text NOT NULL,
            document_id        text NOT NULL,
            created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            created_at         iso_ts NOT NULL DEFAULT now_iso(),
            PRIMARY KEY (asset_id, document_id),
            CONSTRAINT ad_asset_fk FOREIGN KEY (asset_id, tenant_id)
                REFERENCES assets (id, tenant_id) ON DELETE CASCADE,
            CONSTRAINT ad_document_fk FOREIGN KEY (document_id, tenant_id)
                REFERENCES documents (id, tenant_id) ON DELETE CASCADE
        );
    END IF;
END $$;

DO $$ BEGIN
    IF to_regclass('public.soa_clause_documents') IS NULL THEN
        CREATE TABLE soa_clause_documents (
            tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            soa_id             text NOT NULL,
            clause_id          text NOT NULL,
            document_id        text NOT NULL,
            created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            created_at         iso_ts NOT NULL DEFAULT now_iso(),
            PRIMARY KEY (soa_id, clause_id, document_id),
            CONSTRAINT scd_soa_fk FOREIGN KEY (soa_id, tenant_id)
                REFERENCES statements_of_applicability (id, tenant_id) ON DELETE CASCADE,
            CONSTRAINT scd_clause_fk FOREIGN KEY (clause_id, tenant_id)
                REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE,
            CONSTRAINT scd_document_fk FOREIGN KEY (document_id, tenant_id)
                REFERENCES documents (id, tenant_id) ON DELETE CASCADE
        );
    END IF;
END $$;

-- Created only when missing, so a rerun prints nothing.
DO $$ BEGIN
    IF to_regclass('public.ix_dvs_file') IS NULL THEN
        CREATE INDEX ix_dvs_file ON document_version_snapshots (file_id);
    END IF;
    IF to_regclass('public.ix_ad_document') IS NULL THEN
        CREATE INDEX ix_ad_document ON asset_documents (document_id);
    END IF;
    IF to_regclass('public.ix_scd_document') IS NULL THEN
        CREATE INDEX ix_scd_document ON soa_clause_documents (document_id);
    END IF;
END $$;

-- Once a version is PUBLISHED or SUPERSEDED its snapshot and label are part of the signed
-- record, like its content. Only who-did-it columns may still change (a deleted user's id goes
-- to NULL). A cascade from deleting the version itself finds no version row and is allowed.
CREATE OR REPLACE FUNCTION dv_snapshot_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = OLD.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'version % is published and immutable; its snapshot cannot be removed',
                OLD.document_version_id;
        END IF;
        IF ROW(NEW.document_version_id, NEW.format, NEW.file_id, NEW.sha256, NEW.width, NEW.height,
               NEW.content_sha256)
           IS DISTINCT FROM ROW(OLD.document_version_id, OLD.format, OLD.file_id, OLD.sha256,
               OLD.width, OLD.height, OLD.content_sha256) THEN
            RAISE EXCEPTION 'version % is published and immutable; its snapshot cannot change',
                OLD.document_version_id;
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = NEW.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'INSERT' OR NEW.document_version_id IS DISTINCT FROM OLD.document_version_id THEN
            RAISE EXCEPTION 'version % is published and immutable; its snapshot cannot change',
                NEW.document_version_id;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION dv_label_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = OLD.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'version % is published and immutable; its label cannot be removed',
                OLD.document_version_id;
        END IF;
        IF ROW(NEW.document_version_id, NEW.label)
           IS DISTINCT FROM ROW(OLD.document_version_id, OLD.label) THEN
            RAISE EXCEPTION 'version % is published and immutable; its label cannot change',
                OLD.document_version_id;
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = NEW.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'INSERT' OR NEW.document_version_id IS DISTINCT FROM OLD.document_version_id THEN
            RAISE EXCEPTION 'version % is published and immutable; its label cannot change',
                NEW.document_version_id;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
            ('trg_dvs_freeze', 'document_version_snapshots',
             'BEFORE INSERT OR UPDATE OR DELETE', 'dv_snapshot_freeze'),
            ('trg_dvl_freeze', 'document_version_labels',
             'BEFORE INSERT OR UPDATE OR DELETE', 'dv_label_freeze'),
            ('trg_dvl_updated', 'document_version_labels', 'BEFORE UPDATE', 'set_updated_at'))
            AS v(tg, tbl, timing, fn)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = r.tg
                          AND tgrelid = format('public.%I', r.tbl)::regclass) THEN
            EXECUTE format('CREATE TRIGGER %I %s ON %I FOR EACH ROW EXECUTE FUNCTION %I()',
                           r.tg, r.timing, r.tbl, r.fn);
        END IF;
    END LOOP;
END $$;

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads these) ────

DO $$
DECLARE s text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON document_version_snapshots,
              document_version_labels, asset_documents, soa_clause_documents TO app_rw;
        -- Any sequence these tables own (none today: their keys are text).
        FOR s IN SELECT seq.relname FROM pg_class seq
                   JOIN pg_depend d ON d.objid = seq.oid AND d.deptype IN ('a', 'i')
                   JOIN pg_class tbl ON tbl.oid = d.refobjid
                  WHERE seq.relkind = 'S'
                    AND tbl.relname IN ('document_version_snapshots', 'document_version_labels',
                                        'asset_documents', 'soa_clause_documents')
        LOOP
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %I TO app_rw', s);
        END LOOP;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['document_version_snapshots', 'document_version_labels',
                             'asset_documents', 'soa_clause_documents']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
        IF NOT EXISTS (SELECT 1 FROM pg_policies
                        WHERE schemaname = 'public' AND tablename = r
                          AND policyname = 'tenant_isolation') THEN
            EXECUTE format($f$CREATE POLICY tenant_isolation ON %I
                              USING (tenant_id = current_tenant())
                              WITH CHECK (tenant_id = current_tenant())$f$, r);
        END IF;
    END LOOP;
END $$;
