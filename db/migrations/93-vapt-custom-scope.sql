-- #93 — custom VAPT scan scope: a CUSTOM profile beside the four presets, whose handpicked
-- Nuclei selection (tags, severities, categories, template ids) is stored on the scan and on
-- its schedule. Hand-applied; there is no migration tool.
--
-- Run it on a 1.5.0 database, as the SCHEMA OWNER (or a superuser), in the 1.6.0 order
-- (96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92) before the 1.6.0 API starts. It depends only on
-- 69-vulnerability-management.sql. It refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/93-vapt-custom-scope.sql
--
-- What it does:
--   1. Widens vuln_scan_schedules_profile_check and vuln_scans_profile_check to allow 'CUSTOM',
--      keeping the four existing profiles.
--   2. vuln_scans + scope (jsonb: the selection as submitted, plus the template index version and
--      resolved template count the scanner reported) and scope_digest (sha256 of the canonical
--      selection; the scan's scope_key is vapt:CUSTOM:<first 16 hex>, so the re-scan auto-close
--      rule only compares runs of the same selection).
--   3. vuln_scan_schedules + scope (jsonb), copied onto every scan the schedule queues.
--   4. A CUSTOM row must carry its scope: vscan_custom_has_scope, vsched_custom_has_scope.
--
-- No new table, view, function, grant or permission: both tables already have ENABLE + FORCE
-- row-level security and their tenant_isolation policy from 69, which cover the new columns.
-- Existing rows are untouched (their scope stays NULL; no existing row is CUSTOM).
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks vuln_scans.scope_digest or
-- vuln_scan_schedules.scope.
--
-- Mirrors the "1.6.0 #93" section of db/schema.sql and its `-- [1.6.0 #93 profile + scope]`
-- lines in vuln_scan_schedules and vuln_scans. If you change one, change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'vuln_scans'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 93-vapt-custom-scope.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.vuln_scans') IS NULL OR to_regclass('public.vuln_scan_schedules') IS NULL THEN
        RAISE EXCEPTION 'run 93-vapt-custom-scope.sql on a 1.5.0 database: apply 69-vulnerability-management.sql first';
    END IF;
END $$;

-- ── profile CHECKs: allow CUSTOM ────────────────────────────────────────────────────────
-- Replaced only when the current definition lacks the value, so a rerun is silent.

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.vuln_scan_schedules'::regclass
                      AND conname = 'vuln_scan_schedules_profile_check'
                      AND pg_get_constraintdef(oid) LIKE '%CUSTOM%') THEN
        ALTER TABLE vuln_scan_schedules DROP CONSTRAINT IF EXISTS vuln_scan_schedules_profile_check;
        ALTER TABLE vuln_scan_schedules ADD CONSTRAINT vuln_scan_schedules_profile_check
            CHECK (profile IN ('PORTS', 'TLS_WEB', 'FULL', 'CONTAINER_IMAGE', 'CUSTOM'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.vuln_scans'::regclass
                      AND conname = 'vuln_scans_profile_check'
                      AND pg_get_constraintdef(oid) LIKE '%CUSTOM%') THEN
        ALTER TABLE vuln_scans DROP CONSTRAINT IF EXISTS vuln_scans_profile_check;
        ALTER TABLE vuln_scans ADD CONSTRAINT vuln_scans_profile_check
            CHECK (profile IS NULL OR profile IN ('PORTS', 'TLS_WEB', 'FULL', 'CONTAINER_IMAGE', 'CUSTOM'));
    END IF;
END $$;

-- ── scope columns ───────────────────────────────────────────────────────────────────────
-- Checked first rather than ADD COLUMN IF NOT EXISTS, which prints a NOTICE on every rerun.

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vuln_scan_schedules' AND column_name = 'scope') THEN
        ALTER TABLE vuln_scan_schedules ADD COLUMN scope jsonb;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vuln_scans' AND column_name = 'scope') THEN
        ALTER TABLE vuln_scans ADD COLUMN scope jsonb;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vuln_scans' AND column_name = 'scope_digest') THEN
        ALTER TABLE vuln_scans ADD COLUMN scope_digest text;
    END IF;
END $$;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.vuln_scan_schedules'::regclass
                      AND conname = 'vsched_custom_has_scope') THEN
        ALTER TABLE vuln_scan_schedules ADD CONSTRAINT vsched_custom_has_scope
            CHECK (profile <> 'CUSTOM' OR scope IS NOT NULL);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.vuln_scans'::regclass
                      AND conname = 'vscan_custom_has_scope') THEN
        ALTER TABLE vuln_scans ADD CONSTRAINT vscan_custom_has_scope
            CHECK (profile <> 'CUSTOM' OR (scope IS NOT NULL AND scope_digest IS NOT NULL));
    END IF;
END $$;
