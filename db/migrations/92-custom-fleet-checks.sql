-- #92 — custom Fleet / osquery checks in Control tests. An Admin writes a read-only osquery policy
-- (or picks a template), AuditRail pushes it to the BUNDLED Fleet as a global policy named
-- "AuditRail custom · <slug>", maps the per-host results back, and evaluates them as a control
-- test with the same links, exceptions, findings and drift as the built-in tests. Hand-applied;
-- there is no migration tool.
--
-- Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order (96, 91, 86, 85, 87, 93, 97, 95, 92).
--
-- That is: as the SCHEMA OWNER (or a superuser), in the order
-- (96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92), before the 1.6.0 API starts. It is the last
-- file of 1.6.0 and depends only on 37-control-tests.sql (and on evidence, which every database
-- has). It refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/92-custom-fleet-checks.sql
--
-- What it does:
--   1. Creates custom_host_checks: one row per custom check, owning exactly one control_tests
--      row (test_key 'custom_fleet.<slug>', composite FK, RESTRICT, unique), with its SQL, target
--      platforms, severity, template, enabled flag, the Fleet policy id and last push state. A
--      deleted check is kept as a tombstone (deleted_at, always disabled) so the control test's
--      run history and evidence stay.
--   2. Creates custom_host_check_versions: append-only (deny_update) history of exactly what SQL
--      ran on hosts, for which platforms, who changed it and when. DELETE is allowed only as the
--      cascade from its check (the M6 rule), which the API never does.
--   3. Creates control_test_evidence: links the evidence a passing run wrote to that run
--      (composite FKs; both CASCADE, so deleting an evidence item stays possible).
--   4. ENABLE + FORCE row-level security, the tenant_isolation policy and app_rw grants on all
--      three (and on the versions' seq sequence). FORCE is safe: no SECURITY DEFINER function reads
--      them. If one ever does, FORCE must come off it (see 25).
--   5. RBAC: control_tests gains `add` (author or change a query) and `delete`. They go to the
--      Admin SYSTEM role only (Decision 7): an Editor does not get them, and custom roles are left
--      alone, so an auditor gets them only when an Admin ticks them on the Roles screen.
--
-- No view, no function, no change to any existing table or row other than the role_permissions
-- backfill. Safe to run more than once: every statement is guarded, and a second run changes
-- nothing and prints nothing. main.py refuses to start against a database that lacks the three
-- tables.
--
-- Mirrors the "1.6.0 #92" section of db/schema.sql. If you change one, change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'control_tests'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 92-custom-fleet-checks.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.control_tests') IS NULL OR to_regclass('public.control_test_runs') IS NULL THEN
        RAISE EXCEPTION 'run 92-custom-fleet-checks.sql on a 1.5.0 database: apply 37-control-tests.sql first';
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────
-- Checked first rather than CREATE ... IF NOT EXISTS, which prints a NOTICE on every rerun.

DO $$ BEGIN
    IF to_regclass('public.custom_host_checks') IS NULL THEN
        CREATE TABLE custom_host_checks (
            id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
            tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            slug               text NOT NULL CHECK (slug ~ '^[a-z0-9_]{3,48}$'),
            name               text NOT NULL CHECK (length(btrim(name)) > 0),
            description        text,
            resolution         text,
            platforms          text[] NOT NULL
                               CHECK (cardinality(platforms) > 0
                                      AND platforms <@ ARRAY['linux', 'windows', 'darwin']::text[]),
            severity           text NOT NULL DEFAULT 'MEDIUM'
                               CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
            query              text NOT NULL
                               CHECK (length(btrim(query)) > 0 AND octet_length(query) <= 8192),
            template_key       text,
            template_params    jsonb NOT NULL DEFAULT '{}'::jsonb
                               CHECK (jsonb_typeof(template_params) = 'object'),
            enabled            boolean NOT NULL DEFAULT true,
            control_test_id    text NOT NULL,
            fleet_policy_id    bigint,
            fleet_synced_at    iso_ts,
            fleet_sync_error   text,
            deleted_at         iso_ts,
            deleted_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            created_at         iso_ts NOT NULL DEFAULT now_iso(),
            updated_at         iso_ts NOT NULL DEFAULT now_iso(),
            UNIQUE (id, tenant_id),
            UNIQUE (tenant_id, slug),
            UNIQUE (control_test_id),
            CONSTRAINT chc_deleted_is_disabled CHECK (deleted_at IS NULL OR NOT enabled),
            CONSTRAINT chc_control_test_fk FOREIGN KEY (control_test_id, tenant_id)
                REFERENCES control_tests (id, tenant_id) ON DELETE RESTRICT
        );
    END IF;
    IF to_regclass('public.custom_host_check_versions') IS NULL THEN
        CREATE TABLE custom_host_check_versions (
            id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
            tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            check_id           text NOT NULL,
            seq                bigserial NOT NULL,
            query              text NOT NULL,
            query_sha256       text NOT NULL CHECK (query_sha256 ~ '^[0-9a-f]{64}$'),
            platforms          text[] NOT NULL,
            template_key       text,
            template_params    jsonb,
            changed_by_user_id text REFERENCES users(id),
            created_at         iso_ts NOT NULL DEFAULT now_iso(),
            UNIQUE (id, tenant_id),
            CONSTRAINT chcv_check_fk FOREIGN KEY (check_id, tenant_id)
                REFERENCES custom_host_checks (id, tenant_id) ON DELETE CASCADE
        );
    END IF;
    IF to_regclass('public.control_test_evidence') IS NULL THEN
        CREATE TABLE control_test_evidence (
            tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            run_id      text NOT NULL,
            evidence_id text NOT NULL,
            created_at  iso_ts NOT NULL DEFAULT now_iso(),
            PRIMARY KEY (run_id, evidence_id),
            CONSTRAINT ctev_run_fk FOREIGN KEY (run_id, tenant_id)
                REFERENCES control_test_runs (id, tenant_id) ON DELETE CASCADE,
            CONSTRAINT ctev_evidence_fk FOREIGN KEY (evidence_id, tenant_id)
                REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
        );
    END IF;
END $$;

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

DO $$ BEGIN
    IF to_regclass('public.ix_custom_host_checks_live') IS NULL THEN
        CREATE INDEX ix_custom_host_checks_live ON custom_host_checks (tenant_id, enabled)
            WHERE deleted_at IS NULL;
    END IF;
    IF to_regclass('public.ix_chcv_check') IS NULL THEN
        CREATE INDEX ix_chcv_check ON custom_host_check_versions (check_id, seq);
    END IF;
    IF to_regclass('public.ix_ctev_evidence') IS NULL THEN
        CREATE INDEX ix_ctev_evidence ON control_test_evidence (evidence_id);
    END IF;
END $$;

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
            ('trg_custom_host_checks_updated', 'custom_host_checks', 'set_updated_at'),
            ('trg_chcv_immutable', 'custom_host_check_versions', 'deny_update')) AS v(tg, tbl, fn)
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
        GRANT SELECT, INSERT, UPDATE, DELETE ON custom_host_checks, custom_host_check_versions,
              control_test_evidence TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE custom_host_check_versions_seq_seq TO app_rw;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['custom_host_checks', 'custom_host_check_versions', 'control_test_evidence']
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

-- ── RBAC: control_tests.add and .delete for the Admin system role only (Decision 7) ──────
-- The Super Admin needs no rows (they hold every permission in code). Editor and Viewer are not
-- given them, and custom roles are left alone: an Admin ticks them on the Roles screen.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'control_tests', a.action
  FROM roles r
 CROSS JOIN (VALUES ('add'), ('delete')) AS a(action)
 WHERE r.is_system = 1 AND r.name = 'Admin'
ON CONFLICT (role_id, module, action) DO NOTHING;
