-- #56 — bundled headless Fleet + osquery, and the offline auditrail-agent installer. Hand-applied;
-- there is no migration tool.
--
-- Run it on a 1.3.0 database, as the SCHEMA OWNER (or a superuser), in the 1.4.0 order
-- (36, 66, 67, 68, 69, 56, 70, 37), before the 1.4.0 API starts. It needs 36-integrations.sql
-- first: agent_enrollments references connectors.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/56-fleet-agent.sql
--
-- What it does:
--   1. One new tenant table, agent_enrollments: an "Add server" package build and its
--      time-limited, count-limited LAN download token (only sha256 of the token is stored).
--   2. Widens files.purpose to allow 'AGENT_PACKAGE'. purpose is a security boundary (see the
--      files table in db/schema.sql): the public installer route serves ONLY rows its own build
--      path created, so an evidence upload can never be fetched through an agent token.
--   3. Grants for app_rw, ENABLE + FORCE row-level security and a tenant_isolation policy.
--      FORCE is safe for the same reason as on #36's tables: no SECURITY DEFINER function reads
--      it. The public route binds the tenant from the URL and looks the token up UNDER RLS.
--   4. The `servers` permission module on every organisation's SYSTEM roles: Admin view + add +
--      edit + delete, Editor view + add + edit, Viewer view. Custom roles are left alone.
--
-- Host inventory, checks, objects and evidence reuse #36's integration_hosts,
-- host_check_results, connector_objects and connector_evidence_snapshots; nothing else changes.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks agent_enrollments.
--
-- Mirrors db/schema.sql §1.4.0 #56 (and its files.purpose CHECK). If you change one, change the
-- other. The permission backfill is data only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 56-fleet-agent.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
    IF to_regclass('public.connectors') IS NULL THEN
        RAISE EXCEPTION 'run 36-integrations.sql before 56-fleet-agent.sql: agent_enrollments references connectors';
    END IF;
END $$;

-- ── files.purpose: allow AGENT_PACKAGE ─────────────────────────────────────────────────
-- Replaced only when the current definition lacks the value, so a rerun is silent. A database
-- that gained `purpose` by hand (main.py's _REQUIRED_COLUMNS hint) may have no CHECK at all;
-- it gets one here too.

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.files'::regclass AND conname = 'files_purpose_check'
                      AND pg_get_constraintdef(oid) LIKE '%AGENT_PACKAGE%') THEN
        ALTER TABLE files DROP CONSTRAINT IF EXISTS files_purpose_check;
        ALTER TABLE files ADD CONSTRAINT files_purpose_check
            CHECK (purpose IN ('GENERIC', 'DOC_IMAGE', 'AGENT_PACKAGE'));
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS agent_enrollments (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_id        text NOT NULL,
    label               text NOT NULL CHECK (length(btrim(label)) > 0),
    package_os          text NOT NULL CHECK (package_os IN ('DEB', 'RPM', 'MSI', 'PKG')),
    lan_host            text,
    status              text NOT NULL DEFAULT 'BUILDING'
                        CHECK (status IN ('BUILDING', 'READY', 'FAILED', 'REVOKED', 'EXPIRED')),
    package_file_id     text,
    package_sha256      text,
    orbit_version       text,
    osquery_version     text,
    build_error         text,
    install_spki_sha256 text,
    install_cert_sha256 text,
    download_token_hash text UNIQUE,
    download_expires_at iso_ts,
    max_downloads       integer NOT NULL DEFAULT 10 CHECK (max_downloads > 0),
    download_count      integer NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    last_downloaded_at  iso_ts,
    last_download_ip    inet,
    created_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    revoked_at          iso_ts,
    UNIQUE (id, tenant_id),
    CONSTRAINT agent_enrollments_ready_has_package
        CHECK (status <> 'READY' OR (package_file_id IS NOT NULL AND package_sha256 IS NOT NULL)),
    CONSTRAINT agent_enrollments_revoked_has_time
        CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
    CONSTRAINT agent_enrollments_connector_fk FOREIGN KEY (connector_id, tenant_id)
        REFERENCES connectors (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT agent_enrollments_file_fk FOREIGN KEY (package_file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

-- ── indexes and triggers ────────────────────────────────────────────────────────────────

DO $$ BEGIN
    IF to_regclass('public.ix_agent_enrollments_recent') IS NULL THEN
        CREATE INDEX ix_agent_enrollments_recent ON agent_enrollments (tenant_id, created_at DESC);
    END IF;
    IF to_regclass('public.ix_agent_enrollments_connector') IS NULL THEN
        CREATE INDEX ix_agent_enrollments_connector ON agent_enrollments (connector_id);
    END IF;
END $$;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_agent_enrollments_updated'
                      AND tgrelid = 'public.agent_enrollments'::regclass) THEN
        CREATE TRIGGER trg_agent_enrollments_updated BEFORE UPDATE ON agent_enrollments
            FOR EACH ROW EXECUTE FUNCTION set_updated_at();
    END IF;
END $$;

-- ── grants and row-level security ───────────────────────────────────────────────────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON agent_enrollments TO app_rw;
    END IF;
END $$;

DO $$ BEGIN
    ALTER TABLE agent_enrollments ENABLE ROW LEVEL SECURITY;
    ALTER TABLE agent_enrollments FORCE ROW LEVEL SECURITY;
    IF NOT EXISTS (SELECT 1 FROM pg_policies
                    WHERE schemaname = 'public' AND tablename = 'agent_enrollments'
                      AND policyname = 'tenant_isolation') THEN
        CREATE POLICY tenant_isolation ON agent_enrollments
            USING (tenant_id = current_tenant())
            WITH CHECK (tenant_id = current_tenant());
    END IF;
END $$;

-- ── RBAC: the servers module on every organisation's system roles ───────────────────────
-- The Super Admin needs no rows (they hold every permission in code). Memberships with no
-- role_id resolve through SYSTEM_ROLES in code and need nothing. Pairing the bundled Fleet is
-- governed by `connectors`, not by this module.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'servers', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Editor', 'view'), ('Editor', 'add'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
