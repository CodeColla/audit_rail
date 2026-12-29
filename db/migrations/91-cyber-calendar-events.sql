-- #91 — Cyber Calendar: one table for the "other" events the merged calendar shows next to tasks
-- and the compliance calendar (org events, change freezes, holidays, board meetings, training
-- sessions). Hand-applied; there is no migration tool.
--
-- Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order (96, 91, 86, 85, 87, 93, 97,
-- 95, 92), before the 1.6.0 API starts. It depends on no other 1.6.0 file. It refuses to run as
-- app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/91-cyber-calendar-events.sql
--
-- What it does:
--   1. Creates calendar_events, its indexes and its updated_at trigger.
--   2. Grants app_rw SELECT, INSERT, UPDATE, DELETE on it (it owns no sequence: text uuid keys),
--      and gives it ENABLE + FORCE row-level security with the tenant_isolation policy, so it
--      does not rely on 25 being re-run afterwards. FORCE is safe: no SECURITY DEFINER function
--      reads this table. If one ever does, FORCE must come off it (see 25).
--   3. Seeds the 'calendar_event_category' vocabulary for every existing organisation. New
--      organisations get it from api/domain/vocabularies.KINDS at signup.
--
-- It alters no existing table: calendar_activities, calendar_occurrences and the daily calendar
-- job are untouched, so the annual compliance calendar's schedules and reports keep working as
-- they are. No view, no function, no permission: the Cyber Calendar reuses the `tasks` module.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks this table.
--
-- Mirrors the "1.6.0 #91" section of db/schema.sql. If you change one, change the other. The
-- vocabulary seed is data only and mirrors KINDS['calendar_event_category'] in
-- api/domain/vocabularies.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'people'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 91-cyber-calendar-events.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.calendar_occurrences') IS NULL OR to_regclass('public.vendor_questionnaires') IS NULL THEN
        RAISE EXCEPTION 'run 91-cyber-calendar-events.sql on a 1.5.0 database: apply the 1.4.0 and 1.5.0 migrations first';
    END IF;
END $$;

-- ── table ───────────────────────────────────────────────────────────────────────────────
-- An all-day event stores plain dates (YYYY-MM-DD); a timed one stores local date-times
-- (YYYY-MM-DDTHH:MM). Both are text, so ends_on >= starts_on compares them correctly only when
-- they share a shape, which the API guarantees and ce_all_day_is_dates pins for all-day rows.

CREATE TABLE IF NOT EXISTS calendar_events (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    title              text NOT NULL CHECK (length(btrim(title)) > 0),
    description        text,
    category           text NOT NULL DEFAULT 'Other',   -- lookup_values kind 'calendar_event_category'
    starts_on          iso_ts NOT NULL,
    ends_on            iso_ts NOT NULL,
    all_day            boolean NOT NULL DEFAULT true,
    owner_person_id    text,
    visibility         text NOT NULL DEFAULT 'ORG' CHECK (visibility IN ('ORG')),
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT ce_ends_after_start CHECK (ends_on >= starts_on),
    CONSTRAINT ce_all_day_is_dates CHECK (NOT all_day OR (length(starts_on) = 10 AND length(ends_on) = 10)),
    CONSTRAINT ce_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (owner_person_id)
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE INDEX IF NOT EXISTS ix_calendar_events_range ON calendar_events (tenant_id, starts_on, ends_on);
CREATE INDEX IF NOT EXISTS ix_calendar_events_owner ON calendar_events (owner_person_id);

-- ── trigger ─────────────────────────────────────────────────────────────────────────────

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_calendar_events_updated'
                      AND tgrelid = 'public.calendar_events'::regclass) THEN
        CREATE TRIGGER trg_calendar_events_updated BEFORE UPDATE ON calendar_events
            FOR EACH ROW EXECUTE FUNCTION set_updated_at();
    END IF;
END $$;

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads it) ────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON calendar_events TO app_rw;
    END IF;
END $$;

ALTER TABLE calendar_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE calendar_events FORCE ROW LEVEL SECURITY;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies
                    WHERE schemaname = 'public' AND tablename = 'calendar_events'
                      AND policyname = 'tenant_isolation') THEN
        CREATE POLICY tenant_isolation ON calendar_events
            USING (tenant_id = current_tenant())
            WITH CHECK (tenant_id = current_tenant());
    END IF;
END $$;

-- ── vocabulary: calendar_event_category for every existing organisation ─────────────────
-- ON CONFLICT on lookup_values' own UNIQUE (tenant_id, kind, value): a rerun adds nothing, and
-- a value an admin already added by hand is left as it is.

INSERT INTO lookup_values (tenant_id, kind, value, sort_order, is_active)
SELECT tn.id, 'calendar_event_category', v.value, v.sort_order, 1
  FROM tenants tn
 CROSS JOIN (VALUES ('Org event', 0), ('Change freeze', 1), ('Holiday', 2),
                    ('Board / management meeting', 3), ('Training session', 4),
                    ('Other', 5)) AS v(value, sort_order)
ON CONFLICT (tenant_id, kind, value) DO NOTHING;
