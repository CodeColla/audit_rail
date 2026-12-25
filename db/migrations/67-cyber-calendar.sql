-- #67 — annual cybersecurity calendar inside Tasks. Hand-applied; there is no migration tool.
--
-- Run it on a 1.3.0 database, as the SCHEMA OWNER (or a superuser), in the 1.4.0 order
-- (36, 66, 67, 68, 69, 56, 70, 37), before the 1.4.0 API starts:
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/67-cyber-calendar.sql
--
-- What it does:
--   1. Creates calendar_activities and calendar_occurrences, their indexes and their
--      updated_at triggers.
--   2. Grants app_rw SELECT, INSERT, UPDATE, DELETE on both, and enables row-level security
--      with the tenant_isolation policy on both (ENABLE, never FORCE: see 25). It does not rely
--      on 25 being re-run afterwards.
--   3. Seeds the 'calendar_activity_type' vocabulary for every existing organisation. New
--      organisations get it from api/domain/vocabularies.KINDS at signup.
-- No RBAC change: the calendar uses the existing `tasks` module. No views.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing and
-- prints nothing. main.py refuses to start against a database that lacks these tables.
--
-- Mirrors db/schema.sql §1.4.0 #67. If you change one, change the other. The vocabulary seed is
-- data only and mirrors KINDS['calendar_activity_type'] in api/domain/vocabularies.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 67-cyber-calendar.sql as the schema owner: % cannot see every organisation''s vocabularies', current_user;
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────
-- Guarded by to_regclass rather than CREATE TABLE IF NOT EXISTS, so a rerun is silent.

DO $$
BEGIN
    IF to_regclass('public.calendar_activities') IS NULL THEN
        CREATE TABLE calendar_activities (
            id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
            tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            title              text NOT NULL,
            description        text,
            activity_type      text NOT NULL,
            department         text,
            owner_person_id    text,
            start_date         iso_ts NOT NULL,
            end_date           iso_ts,
            frequency          text CHECK (frequency IN ('DAILY', 'WEEKLY', 'MONTHLY', 'QUARTERLY', 'YEARLY')),
            interval_count     integer CHECK (interval_count IS NULL OR interval_count > 0),
            task_id            text,
            control_id         text,
            status             text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
            created_by_user_id text REFERENCES users(id),
            created_at         iso_ts NOT NULL DEFAULT now_iso(),
            updated_at         iso_ts NOT NULL DEFAULT now_iso(),
            UNIQUE (id, tenant_id),
            CONSTRAINT ca_recurrence_shape CHECK ((frequency IS NULL) = (interval_count IS NULL)),
            CONSTRAINT ca_end_after_start CHECK (end_date IS NULL OR end_date >= start_date),
            FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
            FOREIGN KEY (task_id, tenant_id)    REFERENCES tasks (id, tenant_id) ON DELETE SET NULL (task_id),
            FOREIGN KEY (control_id, tenant_id) REFERENCES controls (id, tenant_id) ON DELETE SET NULL (control_id)
        );
    END IF;
    IF to_regclass('public.calendar_occurrences') IS NULL THEN
        CREATE TABLE calendar_occurrences (
            id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
            tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            activity_id          text NOT NULL,
            due_date             iso_ts NOT NULL,
            rescheduled_from     iso_ts,
            status               text NOT NULL DEFAULT 'PLANNED'
                                     CHECK (status IN ('PLANNED', 'IN_PROGRESS', 'DONE', 'SKIPPED')),
            completed_at         iso_ts,
            completed_by_user_id text REFERENCES users(id),
            evidence_id          text,
            task_run_id          text,
            notes                text,
            due_soon_notified_at iso_ts,
            overdue_notified_at  iso_ts,
            created_at           iso_ts NOT NULL DEFAULT now_iso(),
            updated_at           iso_ts NOT NULL DEFAULT now_iso(),
            UNIQUE (id, tenant_id),
            UNIQUE (activity_id, due_date),
            CONSTRAINT co_done_has_completed_at CHECK (status <> 'DONE' OR completed_at IS NOT NULL),
            FOREIGN KEY (activity_id, tenant_id) REFERENCES calendar_activities (id, tenant_id) ON DELETE CASCADE,
            FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE SET NULL (evidence_id),
            FOREIGN KEY (task_run_id, tenant_id) REFERENCES task_runs (id, tenant_id) ON DELETE SET NULL (task_run_id)
        );
    END IF;
END $$;

-- ── indexes and updated_at triggers ─────────────────────────────────────────────────────

DO $$
BEGIN
    IF to_regclass('public.ix_cal_occ_year') IS NULL THEN
        CREATE INDEX ix_cal_occ_year ON calendar_occurrences (tenant_id, due_date);
    END IF;
    IF to_regclass('public.ix_cal_act_type') IS NULL THEN
        CREATE INDEX ix_cal_act_type ON calendar_activities (tenant_id, activity_type);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_calendar_activities_updated'
                      AND tgrelid = 'public.calendar_activities'::regclass) THEN
        CREATE TRIGGER trg_calendar_activities_updated BEFORE UPDATE ON calendar_activities
            FOR EACH ROW EXECUTE FUNCTION set_updated_at();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_calendar_occurrences_updated'
                      AND tgrelid = 'public.calendar_occurrences'::regclass) THEN
        CREATE TRIGGER trg_calendar_occurrences_updated BEFORE UPDATE ON calendar_occurrences
            FOR EACH ROW EXECUTE FUNCTION set_updated_at();
    END IF;
END $$;

-- ── grants and row-level security (same shape as 25: ENABLE, never FORCE) ──────────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON calendar_activities, calendar_occurrences TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['calendar_activities', 'calendar_occurrences']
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

-- ── vocabulary: calendar_activity_type for every existing organisation ──────────────────
-- ON CONFLICT on lookup_values' own UNIQUE (tenant_id, kind, value): a rerun adds nothing, and
-- a value an admin already added by hand is left as it is.

INSERT INTO lookup_values (tenant_id, kind, value, sort_order, is_active)
SELECT tn.id, 'calendar_activity_type', v.value, v.sort_order, 1
  FROM tenants tn
 CROSS JOIN (VALUES ('Access review', 0), ('VAPT', 1), ('DR drill', 2), ('BCP test', 3),
                    ('Backup restore test', 4), ('Policy review', 5), ('ISO internal audit', 6),
                    ('Risk assessment', 7), ('Management review', 8),
                    ('Security awareness training', 9), ('Vendor review', 10),
                    ('Other', 11)) AS v(value, sort_order)
ON CONFLICT (tenant_id, kind, value) DO NOTHING;
