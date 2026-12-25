-- #68 — certificate, licence and subscription tracking. Hand-applied; there is no migration tool.
--
-- Creates four tables:
--
--   certificates_licenses      TLS certificates, software licences, subscriptions (+ renewal chain)
--   certificate_assets         which assets (applications, systems, services) each one supports
--   certificate_data_items     which data inventory items each one supports
--   certificate_expiry_marks   one row per (certificate, expiry date, 90/60/30/0 threshold) alerted
--
-- plus the RBAC rows for the new `certificates` module on every organisation's system roles. It
-- grants app_rw, enables row-level security and creates the tenant_isolation policy on all four
-- tables itself, so it does not rely on 25 being re-run afterwards. It creates no view.
--
-- Run it on a 1.3.0 database, in the 1.4.0 order (36, 66, 67, 68, 69, 56, 70, 37), before the
-- 1.4.0 API starts. RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here: the
-- role backfill must see every organisation's roles, so it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/68-certificates-licenses.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks these tables.
--
-- Mirrors the "1.4.0 #68" section of db/schema.sql. If you change one, change the other. The
-- permission backfill is data only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 68-certificates-licenses.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS certificates_licenses (
    id                      text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id               text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                    text NOT NULL,
    kind                    text NOT NULL
                            CHECK (kind IN ('TLS_CERTIFICATE', 'SOFTWARE_LICENSE', 'SUBSCRIPTION', 'OTHER')),
    issuer_vendor           text,
    vendor_third_party_id   text,
    version                 text,
    reference               text,
    common_name             text,
    subject_alt_names       text[] NOT NULL DEFAULT '{}',
    seats                   integer CHECK (seats IS NULL OR seats >= 0),
    start_date              iso_ts,
    expiry_date             iso_ts,
    renewal_owner_person_id text,
    lifecycle_status        text NOT NULL DEFAULT 'ACTIVE'
                            CHECK (lifecycle_status IN ('ACTIVE', 'RENEWED', 'RETIRED')),
    renewed_by_id           text,
    auto_renew              boolean NOT NULL DEFAULT false,
    cost_amount             numeric(12,2),
    cost_currency           text,
    notes                   text,
    file_id                 text,
    created_by_user_id      text REFERENCES users(id) ON DELETE SET NULL,
    created_at              iso_ts NOT NULL DEFAULT now_iso(),
    updated_at              iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT certs_renewed_has_successor CHECK (lifecycle_status <> 'RENEWED' OR renewed_by_id IS NOT NULL),
    CONSTRAINT certs_dates_ordered CHECK (start_date IS NULL OR expiry_date IS NULL OR start_date <= expiry_date),
    CONSTRAINT certs_not_own_successor CHECK (renewed_by_id IS DISTINCT FROM id),
    CONSTRAINT certs_vendor_fk FOREIGN KEY (vendor_third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE SET NULL (vendor_third_party_id),
    CONSTRAINT certs_owner_fk FOREIGN KEY (renewal_owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT certs_renewed_by_fk FOREIGN KEY (renewed_by_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE SET NULL (renewed_by_id),
    CONSTRAINT certs_file_fk FOREIGN KEY (file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS certificate_assets (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    certificate_id text NOT NULL,
    asset_id       text NOT NULL,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (certificate_id, asset_id),
    CONSTRAINT cert_assets_cert_fk FOREIGN KEY (certificate_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT cert_assets_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS certificate_data_items (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    certificate_id text NOT NULL,
    data_item_id   text NOT NULL,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (certificate_id, data_item_id),
    CONSTRAINT cert_data_cert_fk FOREIGN KEY (certificate_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT cert_data_item_fk FOREIGN KEY (data_item_id, tenant_id)
        REFERENCES data_items (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS certificate_expiry_marks (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    certificate_id text NOT NULL,
    expiry_date    iso_ts NOT NULL,
    threshold_days smallint NOT NULL CHECK (threshold_days IN (90, 60, 30, 0)),
    notified_at    iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (certificate_id, expiry_date, threshold_days),
    CONSTRAINT cert_marks_cert_fk FOREIGN KEY (certificate_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes and triggers ────────────────────────────────────────────────────────────────
-- Checked against the catalog so a rerun is silent and the output of a real run shows only
-- what changed.

DO $$ BEGIN
    IF to_regclass('public.ix_certs_expiry') IS NULL THEN
        CREATE INDEX ix_certs_expiry ON certificates_licenses (tenant_id, expiry_date)
            WHERE lifecycle_status = 'ACTIVE' AND expiry_date IS NOT NULL;
    END IF;
    IF to_regclass('public.ix_certs_tenant') IS NULL THEN
        CREATE INDEX ix_certs_tenant ON certificates_licenses (tenant_id, kind);
    END IF;
    IF to_regclass('public.ix_cert_assets_asset') IS NULL THEN
        CREATE INDEX ix_cert_assets_asset ON certificate_assets (asset_id);
    END IF;
    IF to_regclass('public.ix_cert_data_items_item') IS NULL THEN
        CREATE INDEX ix_cert_data_items_item ON certificate_data_items (data_item_id);
    END IF;
END $$;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_certificates_licenses_updated'
                      AND tgrelid = 'public.certificates_licenses'::regclass) THEN
        CREATE TRIGGER trg_certificates_licenses_updated BEFORE UPDATE ON certificates_licenses
            FOR EACH ROW EXECUTE FUNCTION set_updated_at();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_certificate_assets_tenant'
                      AND tgrelid = 'public.certificate_assets'::regclass) THEN
        CREATE TRIGGER trg_certificate_assets_tenant BEFORE INSERT ON certificate_assets
            FOR EACH ROW EXECUTE FUNCTION inherit_tenant('certificates_licenses', 'certificate_id');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_certificate_data_items_tenant'
                      AND tgrelid = 'public.certificate_data_items'::regclass) THEN
        CREATE TRIGGER trg_certificate_data_items_tenant BEFORE INSERT ON certificate_data_items
            FOR EACH ROW EXECUTE FUNCTION inherit_tenant('certificates_licenses', 'certificate_id');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_certificate_expiry_marks_tenant'
                      AND tgrelid = 'public.certificate_expiry_marks'::regclass) THEN
        CREATE TRIGGER trg_certificate_expiry_marks_tenant BEFORE INSERT ON certificate_expiry_marks
            FOR EACH ROW EXECUTE FUNCTION inherit_tenant('certificates_licenses', 'certificate_id');
    END IF;
END $$;

-- ── row-level security and grants (same shape as 25: ENABLE, never FORCE) ──────────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON certificates_licenses, certificate_assets,
              certificate_data_items, certificate_expiry_marks TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['certificates_licenses', 'certificate_assets',
                           'certificate_data_items', 'certificate_expiry_marks']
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

-- ── RBAC: the certificates module on every organisation's system roles ──────────────────
-- Admin: view, add, edit, delete. Editor: view, add, edit. Viewer: view. The Super Admin needs no
-- rows (they hold every permission in code). Custom roles are left alone: an admin ticks the
-- module on the Roles screen. Memberships with no role_id resolve through SYSTEM_ROLES in code.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'certificates', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Editor', 'view'), ('Editor', 'add'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
