-- #43 — backfill a linked People row for every existing login. Hand-applied; there is no
-- migration tool.
--
-- Why: since b1bf822 (#27) signup creates the owner as a People row linked to their login
-- (people.user_id), and the Linked login pickers (API tokens, #27) list only people with a login.
-- Logins created before that fix have no such row, so the picker is empty for them and a token
-- with a write permission cannot be created.
--
-- What: for every organisation membership (tenant_members row) that has no person linked to its
-- login in that organisation:
--   1. if a person with the same email already exists in the same organisation and has no login
--      yet, LINK it (set user_id) instead of creating a duplicate;
--   2. otherwise INSERT a person with the fields signup sets: same organisation, full_name and
--      email from the user, state ACTIVE, source MANUAL (created_at/updated_at default to now).
-- Memberships are what people.user_id can point at (composite FK onto tenant_members), so a login
-- that belongs to two organisations gets a person in each, like an invite would. Disabled logins
-- are skipped. A login whose email is already taken by a DIFFERENT login's person in that
-- organisation, or is not a valid email_addr, is skipped; the notice at the end counts them.
--
-- Safe to run more than once: a second run finds nothing left to do.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here. people is protected by
-- row-level security (#25), and the owner is exempt (ENABLE, not FORCE). Run as app_rw it would
-- see no rows and change nothing, so the guard below refuses instead of silently doing nothing.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/43-backfill-linked-people.sql
--
-- Data only: db/schema.sql is unchanged.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'people'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 43-backfill-linked-people.sql as the schema owner: % is subject to row-level security on people', current_user;
    END IF;
END $$;

-- Work list: lower-cased emails, as people.email stores them (email_addr CHECK).
-- Memberships with a usable login and no person linked in their own organisation:
-- (a guarded drop, not DROP TABLE IF EXISTS: that prints a harmless but alarming NOTICE on every run)
DO $$ BEGIN
    IF to_regclass('pg_temp._backfill_todo') IS NOT NULL THEN DROP TABLE pg_temp._backfill_todo; END IF;
END $$;
CREATE TEMP TABLE _backfill_todo AS
SELECT m.tenant_id, m.user_id, m.created_at AS member_since, m.id AS member_id,
       lower(btrim(u.email)) AS email,
       coalesce(nullif(btrim(u.full_name), ''), lower(btrim(u.email))) AS full_name
  FROM tenant_members m
  JOIN users u ON u.id = m.user_id
 WHERE u.status <> 'disabled'
   AND lower(btrim(u.email)) LIKE '%_@_%'
   AND NOT EXISTS (SELECT 1 FROM people p
                    WHERE p.tenant_id = m.tenant_id AND p.user_id = m.user_id);

-- 1. Link an existing, still login-less person with the same email in the same organisation.
--    DISTINCT ON keeps one membership per person if two logins differ only by letter case.
WITH pick AS (
    SELECT DISTINCT ON (p.id) p.id AS person_id, t.user_id
      FROM _backfill_todo t
      JOIN people p ON p.tenant_id = t.tenant_id AND p.email = t.email AND p.user_id IS NULL
     ORDER BY p.id, t.member_since, t.member_id
)
UPDATE people p
   SET user_id = pick.user_id, updated_at = now_iso()
  FROM pick
 WHERE p.id = pick.person_id
   AND NOT EXISTS (SELECT 1 FROM people q
                    WHERE q.tenant_id = p.tenant_id AND q.user_id = pick.user_id);

-- 2. Insert a person for what is still unlinked. ON CONFLICT DO NOTHING covers the one case that
--    cannot be linked or inserted: the email already belongs to another login's person.
INSERT INTO people (id, tenant_id, user_id, full_name, email, state, source)
SELECT gen_random_uuid()::text, t.tenant_id, t.user_id, t.full_name, t.email, 'ACTIVE', 'MANUAL'
  FROM _backfill_todo t
 WHERE NOT EXISTS (SELECT 1 FROM people p
                    WHERE p.tenant_id = t.tenant_id AND p.user_id = t.user_id)
ON CONFLICT DO NOTHING;

DO $$
DECLARE skipped integer;
BEGIN
    SELECT count(*) INTO skipped
      FROM _backfill_todo t
     WHERE NOT EXISTS (SELECT 1 FROM people p
                        WHERE p.tenant_id = t.tenant_id AND p.user_id = t.user_id);
    RAISE NOTICE 'backfill linked people: % membership(s) still without a linked person (email taken by another login)', skipped;
END $$;

DROP TABLE pg_temp._backfill_todo;
