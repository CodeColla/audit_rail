-- #55 — make the 10 remaining tenant views `security_invoker`. Hand-applied; there is no
-- migration tool.
--
-- SECURITY: a plain view reads its tables with the rights of the view's OWNER. The owner is
-- exempt from row-level security (ENABLE, not FORCE: migration 25's definer functions rely on
-- that), so app_rw saw EVERY tenant's rows through these views, even with no tenant set. With
-- `security_invoker = true` a view reads its tables as the caller, so each table's
-- tenant_isolation policy applies. v_evidence_freshness got the same fix in migration 48.
-- Needs PostgreSQL 15+; on an older server this refuses and changes nothing.
--
-- Why ALTER VIEW and not drop-and-recreate (as 48 did): ALTER keeps the definition, the column
-- list, the owner, the grants, any other option and the views that depend on these ones
-- (v_document_expected_signers reads v_people_effective_state; v_document_coverage and
-- v_document_missing_signature_rows read v_document_expected_signers). A view used by another
-- view is checked as the caller of the outer view, so the whole chain flips in this one
-- transaction.
--
-- Safe to run more than once: setting an option a view already has changes nothing, and it
-- prints no NOTICEs. If any of the views is missing it refuses and changes nothing; load the
-- missing view from db/schema.sql first.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), BEFORE the 1.3.0 API starts — the API refuses
-- to boot while any of these views lacks the option:
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/55-view-security-invoker.sql
--
-- Verify afterwards (read-only, any role): 11 rows, every one `t`.
--
--     SELECT c.relname, coalesce('security_invoker=true' = ANY(c.reloptions), false) AS invoker
--       FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
--      WHERE n.nspname = 'public' AND c.relkind = 'v' ORDER BY 1;
--
-- Mirrors db/schema.sql, where each of these views is created WITH (security_invoker = true).

DO $$
DECLARE
    views   text[] := ARRAY['v_activity_chain_breaks', 'v_people_effective_state',
                            'v_evidence_gaps', 'v_document_expected_signers',
                            'v_document_coverage', 'v_document_missing_signature_rows',
                            'v_generated_document_drift', 'v_soa_reason_for_inclusion',
                            'v_assessment_findings', 'v_work_queue'];
    missing text[];
    v       text;
BEGIN
    IF current_setting('server_version_num')::int < 150000 THEN
        RAISE EXCEPTION 'migration 55 needs PostgreSQL 15 or later (security_invoker views); this server is %',
            current_setting('server_version');
    END IF;

    missing := array(SELECT x FROM unnest(views) x
                      WHERE to_regclass('public.' || x) IS NULL ORDER BY x);
    IF cardinality(missing) > 0 THEN
        RAISE EXCEPTION 'migration 55: these views are missing: %. Create them from db/schema.sql first; nothing was changed.',
            array_to_string(missing, ', ');
    END IF;

    FOREACH v IN ARRAY views LOOP
        EXECUTE format('ALTER VIEW public.%I SET (security_invoker = true)', v);
    END LOOP;
END $$;
