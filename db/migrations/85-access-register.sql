-- #85 — employee access register: applications, per-person access grants, their append-only
-- history, and the link from an access-review entry to the grant it was built from. Hand-applied;
-- there is no migration tool.
--
-- Run it on a 1.5.0 database, as the SCHEMA OWNER (or a superuser), in the 1.6.0 order
-- (96, 91, 86, 85, 87, 93, 97, 95, 92) before the 1.6.0 API starts. It depends on no other 1.6.0
-- file, only on 32 (access reviews). It refuses to run as app_rw: the role and lookup backfills
-- must see every organisation's rows.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/85-access-register.sql
--
-- What it does:
--   1. Four new tenant tables: applications, application_access_grants,
--      application_access_events (append-only, deny_update) and application_access_review_links, with
--      their indexes and triggers.
--   2. Grants for app_rw (tables, and the events' seq sequence), ENABLE + FORCE row-level
--      security and a tenant_isolation policy on every new table, so it does not rely on 25 being
--      re-run afterwards. FORCE is safe: no SECURITY DEFINER function reads these tables.
--   3. RBAC: the new `access_register` module on every organisation's SYSTEM roles (Admin all
--      four actions, Editor view/add/edit, Viewer view). Custom roles are left alone.
--   4. Vocabulary: the `application_category` lookup list for every existing organisation.
--
-- The existing access_review_* tables are NOT altered and NOT FORCEd (tests/test_access_reviews.py
-- asserts that): the entry -> grant link is a side table, named outside the access_review_ prefix
-- because that test reads every table matching it as not-FORCEd. No view, no function.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks these tables.
--
-- Mirrors the "1.6.0 #85" section of db/schema.sql. If you change one, change the other. The
-- permission backfill mirrors SYSTEM_ROLES in api/core/permissions.py and the lookup seed mirrors
-- api/domain/vocabularies.py KINDS.

-- A rerun's IF NOT EXISTS notices would hide what a real run reports; warnings and errors still show.
SET client_min_messages = warning;

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 85-access-register.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
    IF to_regclass('public.access_review_entries') IS NULL
       OR to_regclass('public.vendor_questionnaires') IS NULL THEN
        RAISE EXCEPTION 'run 85-access-register.sql on a 1.5.0 database: apply the 1.2.0-1.5.0 migrations first';
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS applications (
    id                        text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                 text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name                      text NOT NULL CHECK (length(btrim(name)) > 0),
    description               text,
    category                  text,                 -- lookup kind application_category (free text)
    asset_id                  text,
    third_party_id            text,
    business_owner_person_id  text,
    technical_owner_person_id text,
    criticality               text NOT NULL DEFAULT 'MEDIUM'
                              CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    auth_method               text CHECK (auth_method IN ('SSO', 'LDAP_AD', 'LOCAL', 'OTHER')),
    privileged_roles          text[] NOT NULL DEFAULT '{}',
    status                    text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED')),
    review_frequency_months   integer CHECK (review_frequency_months BETWEEN 1 AND 60),
    last_reviewed_at          iso_ts,
    created_by_user_id        text REFERENCES users(id) ON DELETE SET NULL,
    created_at                iso_ts NOT NULL DEFAULT now_iso(),
    updated_at                iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT app_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE SET NULL (asset_id),
    CONSTRAINT app_tp_fk FOREIGN KEY (third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE SET NULL (third_party_id),
    CONSTRAINT app_business_owner_fk FOREIGN KEY (business_owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (business_owner_person_id),
    CONSTRAINT app_technical_owner_fk FOREIGN KEY (technical_owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (technical_owner_person_id)
);

CREATE TABLE IF NOT EXISTS application_access_grants (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    application_id     text NOT NULL,
    person_id          text,
    account_name       text NOT NULL CHECK (length(btrim(account_name)) > 0),
    email              text,
    role               text,
    privilege_level    text NOT NULL DEFAULT 'STANDARD'
                       CHECK (privilege_level IN ('STANDARD', 'PRIVILEGED', 'ADMIN')),
    access_type        text NOT NULL DEFAULT 'USER'
                       CHECK (access_type IN ('USER', 'SERVICE_ACCOUNT', 'SHARED', 'TEMPORARY')),
    mfa_status         text NOT NULL DEFAULT 'UNKNOWN' CHECK (mfa_status IN ('ENABLED', 'DISABLED', 'UNKNOWN')),
    last_login         iso_ts,
    granted_at         iso_ts,
    expires_at         iso_ts,
    revoked_at         iso_ts,
    status             text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PENDING_REVOKE', 'REVOKED')),
    source             text NOT NULL DEFAULT 'MANUAL' CHECK (source IN ('MANUAL', 'IMPORT', 'ACCESS_REVIEW')),
    notes              text,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT aag_revoked_has_date CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
    CONSTRAINT aag_application_fk FOREIGN KEY (application_id, tenant_id)
        REFERENCES applications (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT aag_person_fk FOREIGN KEY (person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (person_id)
);

-- Append-only. The entry FK is NO ACTION, not SET NULL: SET NULL is an UPDATE, which
-- deny_update refuses (see the schema.sql section).
CREATE TABLE IF NOT EXISTS application_access_events (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    grant_id               text NOT NULL,
    kind                   text NOT NULL
                           CHECK (kind IN ('CREATED', 'UPDATED', 'STATUS', 'EXPIRY_NOTIFIED')),
    from_status            text,
    to_status              text,
    field_changes          jsonb NOT NULL DEFAULT '{}'::jsonb,
    actor_user_id          text REFERENCES users(id) ON DELETE SET NULL,
    access_review_entry_id text,
    reason                 text,
    seq                    bigserial NOT NULL,
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT aae_grant_fk FOREIGN KEY (grant_id, tenant_id)
        REFERENCES application_access_grants (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT aae_entry_fk FOREIGN KEY (access_review_entry_id, tenant_id)
        REFERENCES access_review_entries (id, tenant_id)
);

CREATE TABLE IF NOT EXISTS application_access_review_links (
    entry_id   text PRIMARY KEY,
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    grant_id   text NOT NULL,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    CONSTRAINT aarl_entry_fk FOREIGN KEY (entry_id, tenant_id)
        REFERENCES access_review_entries (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT aarl_grant_fk FOREIGN KEY (grant_id, tenant_id)
        REFERENCES application_access_grants (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE UNIQUE INDEX IF NOT EXISTS uq_applications_name ON applications (tenant_id, lower(name));
CREATE UNIQUE INDEX IF NOT EXISTS uq_aag_live_account ON application_access_grants (application_id, lower(account_name))
    WHERE status <> 'REVOKED';
CREATE INDEX IF NOT EXISTS ix_aag_person ON application_access_grants (tenant_id, person_id);
CREATE INDEX IF NOT EXISTS ix_aag_expiring ON application_access_grants (tenant_id, expires_at)
    WHERE status = 'ACTIVE' AND expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_aae_grant ON application_access_events (grant_id, created_at, seq);
CREATE INDEX IF NOT EXISTS ix_aae_entry ON application_access_events (access_review_entry_id);
CREATE INDEX IF NOT EXISTS ix_aarl_grant ON application_access_review_links (grant_id);

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
            ('trg_applications_updated', 'applications', 'set_updated_at'),
            ('trg_aag_updated', 'application_access_grants', 'set_updated_at'),
            ('trg_aae_immutable', 'application_access_events', 'deny_update')) AS v(tg, tbl, fn)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = r.tg
                          AND tgrelid = format('public.%I', r.tbl)::regclass) THEN
            EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I '
                           'FOR EACH ROW EXECUTE FUNCTION %I()', r.tg, r.tbl, r.fn);
        END IF;
    END LOOP;
END $$;

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads these) ────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON applications, application_access_grants,
              application_access_events, application_access_review_links TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE application_access_events_seq_seq TO app_rw;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['applications', 'application_access_grants',
                             'application_access_events', 'application_access_review_links']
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

-- ── RBAC: the access_register module on every organisation's system roles ────────────────
-- Mirrors access_reviews: Admin view/add/edit/delete, Editor view/add/edit, Viewer view. The Super
-- Admin needs no rows (they hold every permission in code). Custom roles are left alone: an admin
-- ticks the module on the Roles screen.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'access_register', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Editor', 'view'), ('Editor', 'add'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;

-- ── vocabulary: application_category for every existing organisation ────────────────────
-- ON CONFLICT on lookup_values' own UNIQUE (tenant_id, kind, value): a rerun adds nothing, and a
-- value an admin already added by hand is left as it is.

INSERT INTO lookup_values (tenant_id, kind, value, sort_order, is_active)
SELECT tn.id, 'application_category', v.value, v.sort_order, 1
  FROM tenants tn
 CROSS JOIN (VALUES
    ('Business app', 0),
    ('SaaS', 1),
    ('Infrastructure', 2),
    ('Database', 3),
    ('Identity provider', 4),
    ('Network/security device', 5),
    ('Other', 6)) AS v(value, sort_order)
ON CONFLICT (tenant_id, kind, value) DO NOTHING;
