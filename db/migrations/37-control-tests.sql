-- #37 — automated control tests and drift alerts. Hand-applied; there is no migration tool.
--
-- Creates five tables:
--
--   control_tests            each organisation's copy of the code catalogue (api/control_tests/catalog)
--   control_test_controls    which controls a test proves
--   control_test_exceptions  time-boxed (<= 90 days) accepted failures; revoked, never deleted
--   control_test_runs        APPEND-ONLY run history (deny_update), drift flag, failing items
--   control_test_findings    the finding a failing test opened (one open link per test)
--
-- plus the RBAC rows for the new `control_tests` module on every organisation's system roles.
-- It grants app_rw (tables and the runs' seq sequence), enables AND forces row-level security
-- and creates the tenant_isolation policy on all five tables itself, so it does not rely on 25
-- being re-run afterwards. It creates no view and no function, and alters no existing table.
--
-- Run it on a 1.3.0 database LAST in the 1.4.0 order (36, 66, 67, 68, 69, 56, 70, 37), before
-- the 1.4.0 API starts. RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here:
-- the role backfill must see every organisation's roles, so it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/37-control-tests.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks these tables. The catalogue rows themselves are NOT seeded here: the API
-- creates them per organisation the first time the job or the Control tests screen asks.
--
-- Mirrors the "1.4.0 #37" section of db/schema.sql. If you change one, change the other. The
-- permission backfill is data only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 37-control-tests.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

-- One row per (organisation, catalogue test), created lazily by ensure_catalog(). parameters
-- holds the organisation's overrides of the catalogue's thresholds (e.g. {"min_pct": 95}).
CREATE TABLE IF NOT EXISTS control_tests (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_key             text NOT NULL CHECK (test_key ~ '^[a-z0-9_]+(\.[a-z0-9_]+)+$'),
    name                 text NOT NULL CHECK (length(btrim(name)) > 0),
    description          text,
    source_type          text NOT NULL,
    enabled              boolean NOT NULL DEFAULT true,
    interval_minutes     integer NOT NULL DEFAULT 1440 CHECK (interval_minutes >= 60),
    owner_person_id      text,
    auto_create_finding  boolean NOT NULL DEFAULT true,
    finding_due_days     integer NOT NULL DEFAULT 30 CHECK (finding_due_days > 0),
    count_error_as_drift boolean NOT NULL DEFAULT false,
    parameters           jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_result          text CHECK (last_result IN ('PASS', 'FAIL', 'ERROR', 'SKIP')),
    last_run_at          iso_ts,
    last_pass_at         iso_ts,
    last_fail_at         iso_ts,
    last_drift_at        iso_ts,
    next_run_at          iso_ts,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, test_key),
    CONSTRAINT control_tests_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (owner_person_id)
);

CREATE TABLE IF NOT EXISTS control_test_controls (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id    text NOT NULL,
    control_id text NOT NULL,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (test_id, control_id),
    CONSTRAINT ctc_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctc_control_fk FOREIGN KEY (control_id, tenant_id)
        REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

-- A time-boxed "we know, it is accepted" for a failing test. Revoked, never deleted: the runs
-- it suppressed point at it. The API caps expiry at 90 days; the CHECK is the backstop (91 days,
-- because the API stores the end of the chosen day).
CREATE TABLE IF NOT EXISTS control_test_exceptions (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id            text NOT NULL,
    reason             text NOT NULL CHECK (length(btrim(reason)) > 0),
    expires_at         iso_ts NOT NULL,
    created_by_user_id text NOT NULL REFERENCES users(id),
    revoked_at         iso_ts,
    revoked_by_user_id text REFERENCES users(id),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT cte_expires_after_created CHECK (expires_at > created_at),
    CONSTRAINT cte_at_most_90_days
        CHECK (expires_at::timestamptz <= created_at::timestamptz + interval '91 days'),
    CONSTRAINT cte_revoked_has_who CHECK (revoked_at IS NULL OR revoked_by_user_id IS NOT NULL),
    CONSTRAINT cte_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE
);

-- Append-only (deny_update below). The exception FK is NO ACTION, not SET NULL: SET NULL is an
-- UPDATE the trigger refuses, and exceptions are revoked rather than deleted, so the only
-- delete that reaches them is the test's own cascade, which removes these runs in the same
-- statement. failing_refs: [{kind: connector_object|host|vulnerability|evidence, id, label}].
CREATE TABLE IF NOT EXISTS control_test_runs (
    id                         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id                    text NOT NULL,
    triggered_by               text NOT NULL CHECK (triggered_by IN ('SCHEDULED', 'MANUAL')),
    started_at                 iso_ts NOT NULL,
    finished_at                iso_ts,
    result                     text NOT NULL CHECK (result IN ('PASS', 'FAIL', 'ERROR', 'SKIP')),
    previous_result            text CHECK (previous_result IN ('PASS', 'FAIL', 'ERROR', 'SKIP')),
    is_drift                   boolean NOT NULL DEFAULT false,
    summary                    text NOT NULL,
    details                    jsonb,
    failing_refs               jsonb NOT NULL DEFAULT '[]'::jsonb,
    source_connector_ids       text[] NOT NULL DEFAULT '{}',
    suppressed_by_exception_id text,
    seq                        bigserial NOT NULL,
    UNIQUE (id, tenant_id),
    CONSTRAINT ctr_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctr_exception_fk FOREIGN KEY (suppressed_by_exception_id, tenant_id)
        REFERENCES control_test_exceptions (id, tenant_id)
);

-- Which finding a failing test opened. resolved_at = the test passed again; the finding itself
-- stays open for a human to close (CAPA effectiveness check). uq_ctf_open: one open link per test.
CREATE TABLE IF NOT EXISTS control_test_findings (
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id             text NOT NULL,
    finding_id          text NOT NULL,
    opened_at           iso_ts NOT NULL,
    last_failing_run_id text,
    resolved_at         iso_ts,
    PRIMARY KEY (test_id, finding_id),
    CONSTRAINT ctf_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctf_finding_fk FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctf_run_fk FOREIGN KEY (last_failing_run_id, tenant_id)
        REFERENCES control_test_runs (id, tenant_id) ON DELETE SET NULL (last_failing_run_id)
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE INDEX IF NOT EXISTS ix_control_tests_due ON control_tests (tenant_id, next_run_at) WHERE enabled;
CREATE INDEX IF NOT EXISTS ix_ctc_control ON control_test_controls (control_id);
CREATE INDEX IF NOT EXISTS ix_cte_test ON control_test_exceptions (test_id, expires_at);
CREATE INDEX IF NOT EXISTS ix_ctr_test ON control_test_runs (test_id, started_at DESC, seq DESC);
CREATE INDEX IF NOT EXISTS ix_ctr_drift ON control_test_runs (tenant_id, started_at DESC) WHERE is_drift;
CREATE UNIQUE INDEX IF NOT EXISTS uq_ctf_open ON control_test_findings (test_id) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_ctf_finding ON control_test_findings (finding_id);

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DROP TRIGGER IF EXISTS trg_control_tests_updated ON control_tests;
CREATE TRIGGER trg_control_tests_updated BEFORE UPDATE ON control_tests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: runs cascade from their test (the M6 rule, see deny_update()).
DROP TRIGGER IF EXISTS trg_control_test_runs_immutable ON control_test_runs;
CREATE TRIGGER trg_control_test_runs_immutable BEFORE UPDATE ON control_test_runs
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads these) ────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON control_tests, control_test_controls,
              control_test_exceptions, control_test_runs, control_test_findings TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE control_test_runs_seq_seq TO app_rw;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['control_tests', 'control_test_controls', 'control_test_exceptions',
                             'control_test_runs', 'control_test_findings']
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

-- ── RBAC: the control_tests module on every organisation's system roles ─────────────────
-- Admin: view, edit, approve. Editor: view, edit. Viewer: view. APPROVE = grant or revoke an
-- exception, which silences a failing control's alerts: an Admin act (EDITOR_EXCLUDED). The
-- Super Admin needs no rows (they hold every permission in code). Custom roles are left alone.
-- Memberships with no role_id resolve through SYSTEM_ROLES in code and need nothing.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'control_tests', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'edit'), ('Admin', 'approve'),
               ('Editor', 'view'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
