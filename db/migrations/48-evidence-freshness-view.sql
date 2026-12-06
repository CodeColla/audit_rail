-- #48 — rebuild v_evidence_freshness from db/schema.sql (rehearsal finding B5), and close a
-- tenant-isolation hole in it. Hand-applied; there is no migration tool.
--
-- SECURITY: a plain view reads its tables with the rights of the view's OWNER. The owner is
-- exempt from row-level security (ENABLE, not FORCE), so app_rw saw EVERY tenant's evidence
-- through this view, even with no tenant set. The view is now `security_invoker = true`: it
-- reads `evidence` as the caller, so the tenant_isolation policy applies. Needs PostgreSQL 15+;
-- on an older server this refuses and changes nothing.
--
-- Why: the view is `SELECT e.* ... FROM evidence e`. Postgres expands `e.*` once, when the view
-- is created, so a column added to `evidence` later never reaches the view. Databases created
-- before 1.0.5 got `evidence.source_task_run_id` by a hand ALTER TABLE and still have the old
-- view without it.
--
-- Why not CREATE OR REPLACE VIEW: it may only append columns at the end. On those databases the
-- new column comes before days_to_expiry, so it fails with
--   cannot change name of view column "days_to_expiry" to "source_task_run_id".
-- So this drops and recreates the view in ONE statement (a DO block): atomic even under plain
-- `psql -f`, and it keeps the view's owner, grants and other options as they were. If the
-- view is missing it gets what a fresh load gives: the owner of `evidence`, and app_rw's grant
-- from migration 25.
--
-- Safe to run more than once, and prints no NOTICEs. Nothing depends on this view today; if
-- something ever does, DROP VIEW refuses (RESTRICT) and nothing changes.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here:
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/48-evidence-freshness-view.sql
--
-- Mirrors the view in db/schema.sql. If you change one, change the other (a test compares them).

DO $$
DECLARE
    old_owner   oid;
    old_acl     aclitem[];
    old_options text[];
    had_view    boolean := to_regclass('public.v_evidence_freshness') IS NOT NULL;
    new_owner   oid;
    g           record;
BEGIN
    IF current_setting('server_version_num')::int < 150000 THEN
        RAISE EXCEPTION 'migration 48 needs PostgreSQL 15 or later (security_invoker views); this server is %',
            current_setting('server_version');
    END IF;

    IF had_view THEN
        SELECT relowner, relacl, reloptions INTO old_owner, old_acl, old_options
          FROM pg_class WHERE oid = 'public.v_evidence_freshness'::regclass;
        DROP VIEW public.v_evidence_freshness;
    END IF;

    CREATE VIEW public.v_evidence_freshness WITH (security_invoker = true) AS
    SELECT e.*,
           (e.valid_until::date - current_date) AS days_to_expiry,
           (e.state = 'FULFILLED' AND e.valid_until IS NOT NULL
            AND e.valid_until::date < current_date) AS is_expired,
           (e.state = 'FULFILLED' AND e.valid_until IS NOT NULL
            AND e.valid_until::date BETWEEN current_date AND current_date + 60) AS is_expiring
      FROM evidence e;

    new_owner := coalesce(old_owner,
                          (SELECT relowner FROM pg_class WHERE oid = 'public.evidence'::regclass));
    EXECUTE format('ALTER VIEW public.v_evidence_freshness OWNER TO %I',
                   pg_get_userbyid(new_owner));
    -- Any other option the view had is kept; security_invoker is always forced on.
    old_options := array(SELECT o FROM unnest(old_options) o WHERE o NOT LIKE 'security_invoker=%');
    IF cardinality(old_options) > 0 THEN
        EXECUTE format('ALTER VIEW public.v_evidence_freshness SET (%s)',
                       array_to_string(old_options, ', '));
    END IF;

    IF had_view THEN
        -- The creator's default privileges may have added grants; put back exactly the old ones.
        FOR g IN SELECT DISTINCT grantee FROM aclexplode(
                     (SELECT relacl FROM pg_class WHERE oid = 'public.v_evidence_freshness'::regclass))
                  WHERE grantee <> new_owner LOOP
            EXECUTE format('REVOKE ALL ON public.v_evidence_freshness FROM %s',
                           CASE WHEN g.grantee = 0 THEN 'PUBLIC'
                                ELSE quote_ident(pg_get_userbyid(g.grantee)) END);
        END LOOP;
        FOR g IN SELECT grantee, privilege_type, is_grantable FROM aclexplode(old_acl)
                  WHERE grantee <> old_owner LOOP
            EXECUTE format('GRANT %s ON public.v_evidence_freshness TO %s%s',
                           g.privilege_type,
                           CASE WHEN g.grantee = 0 THEN 'PUBLIC'
                                ELSE quote_ident(pg_get_userbyid(g.grantee)) END,
                           CASE WHEN g.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END);
        END LOOP;
    ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.v_evidence_freshness TO app_rw;
    END IF;
END $$;
