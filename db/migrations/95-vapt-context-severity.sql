-- #95 — context-aware VAPT severity with auditor-editable rules. AuditRail grades each finding in
-- context (exposure of the host, the port, Nuclei tags, correlated findings on the same host,
-- asset criticality) and keeps the scanner's own grade beside it. Hand-applied; there is no
-- migration tool.
--
-- Run it on a 1.5.0 database, as the SCHEMA OWNER (or a superuser), in the 1.6.0 order
-- (96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92) before the 1.6.0 API starts. It depends only on
-- 69-vulnerability-management.sql (93 matters only to the #69 shape test). It refuses to run as
-- app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/95-vapt-context-severity.sql
--
-- What it does:
--   1. Creates vuln_severity_rules (the grading rules: built-ins are seeded lazily per organisation
--      by the API, custom ones are added by Admins/Auditors), its index and updated_at trigger,
--      with ENABLE + FORCE row-level security, the tenant_isolation policy and app_rw grants.
--      FORCE is safe: no SECURITY DEFINER function reads it. If one ever does, FORCE must come
--      off it (see 25).
--   2. vulnerabilities + scanner_severity (the scanner's own grade, backfilled = severity for
--      every existing row, then NOT NULL), severity_source (SCANNER | RULE | MANUAL, default
--      SCANNER), severity_rule_id (composite FK to the rule, SET NULL when a custom rule is
--      deleted), severity_reason, severity_adjusted_at and rule_tags (Nuclei info.tags). A MANUAL
--      grade must carry its reason (vuln_manual_has_reason). Index (tenant_id, scanner_severity).
--      `severity` stays the EFFECTIVE grade every consumer already reads; this file does not
--      change it. Existing rows keep their grade until an Admin previews and runs "Re-grade".
--   3. vulnerability_occurrences + adjusted_severity, severity_rule_id, severity_reason: the grade
--      that applied at that scan, for immutable scan evidence. NULL on sightings recorded before
--      1.6.0; `severity` there stays the scanner's.
--   4. vuln_scan_targets + exposure (INTERNET | DMZ | INTERNAL, NULL = inferred from the IP).
--
-- No view, no function, no permission: the rules reuse the `vulnerabilities` module (view to read,
-- approve to change them and to re-grade). No existing value changes: the only write is the
-- scanner_severity backfill of the new column.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing and
-- prints nothing. main.py refuses to start against a database that lacks
-- vulnerabilities.scanner_severity, vuln_severity_rules.conditions or vuln_scan_targets.exposure.
--
-- Mirrors the "1.6.0 #95" section of db/schema.sql and its `-- [1.6.0 #95 columns]` lines in
-- vuln_scan_targets, vulnerabilities and vulnerability_occurrences. If you change one, change
-- the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'vulnerabilities'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 95-vapt-context-severity.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.vulnerabilities') IS NULL OR to_regclass('public.vuln_scan_targets') IS NULL
       OR to_regclass('public.vulnerability_occurrences') IS NULL THEN
        RAISE EXCEPTION 'run 95-vapt-context-severity.sql on a 1.5.0 database: apply 69-vulnerability-management.sql first';
    END IF;
END $$;

-- ── vuln_severity_rules ─────────────────────────────────────────────────────────────────
-- Checked first rather than CREATE ... IF NOT EXISTS, which prints a NOTICE on every rerun.

DO $$ BEGIN
    IF to_regclass('public.vuln_severity_rules') IS NULL THEN
        CREATE TABLE vuln_severity_rules (
            id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
            tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
            name               text NOT NULL CHECK (length(btrim(name)) > 0),
            description        text,
            enabled            boolean NOT NULL DEFAULT true,
            priority           integer NOT NULL DEFAULT 100 CHECK (priority BETWEEN 0 AND 10000),
            conditions         jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(conditions) = 'object'),
            action             text NOT NULL
                               CHECK (action IN ('SET', 'RAISE_TO_AT_LEAST', 'LOWER_TO_AT_MOST')),
            target_severity    text NOT NULL
                               CHECK (target_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
            is_builtin         boolean NOT NULL DEFAULT false,
            builtin_key        text,
            created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
            created_at         iso_ts NOT NULL DEFAULT now_iso(),
            updated_at         iso_ts NOT NULL DEFAULT now_iso(),
            UNIQUE (id, tenant_id),
            UNIQUE (tenant_id, builtin_key),
            CONSTRAINT vsr_builtin_has_key CHECK (is_builtin = (builtin_key IS NOT NULL))
        );
    END IF;
    IF to_regclass('public.ix_vuln_severity_rules_order') IS NULL THEN
        CREATE INDEX ix_vuln_severity_rules_order ON vuln_severity_rules (tenant_id, priority);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_vuln_severity_rules_updated'
                      AND tgrelid = 'public.vuln_severity_rules'::regclass) THEN
        CREATE TRIGGER trg_vuln_severity_rules_updated BEFORE UPDATE ON vuln_severity_rules
            FOR EACH ROW EXECUTE FUNCTION set_updated_at();
    END IF;
END $$;

-- ── vulnerabilities: the scanner's grade beside the effective one ───────────────────────
-- scanner_severity is added nullable, backfilled from the current grade, then made NOT NULL, so
-- a run interrupted half-way is finished by the next one.

DO $$ DECLARE trg_state "char"; BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerabilities' AND column_name = 'scanner_severity') THEN
        ALTER TABLE vulnerabilities ADD COLUMN scanner_severity text
            CHECK (scanner_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'));
    END IF;
    IF EXISTS (SELECT 1 FROM vulnerabilities WHERE scanner_severity IS NULL) THEN
        -- The backfill must not touch existing rows: trg_vulnerabilities_updated would rewrite
        -- updated_at on every one of them. Pause that trigger for this statement only. This DO
        -- block is atomic, so an error rolls the pause back too.
        SELECT t.tgenabled INTO trg_state FROM pg_trigger t
         WHERE t.tgrelid = 'public.vulnerabilities'::regclass
           AND t.tgname = 'trg_vulnerabilities_updated' AND NOT t.tgisinternal;
        IF trg_state = 'O' THEN
            ALTER TABLE vulnerabilities DISABLE TRIGGER trg_vulnerabilities_updated;
        ELSIF trg_state = 'A' THEN
            ALTER TABLE vulnerabilities DISABLE TRIGGER trg_vulnerabilities_updated;
        END IF;
        UPDATE vulnerabilities SET scanner_severity = severity WHERE scanner_severity IS NULL;
        IF trg_state = 'O' THEN
            ALTER TABLE vulnerabilities ENABLE TRIGGER trg_vulnerabilities_updated;
        ELSIF trg_state = 'A' THEN
            ALTER TABLE vulnerabilities ENABLE ALWAYS TRIGGER trg_vulnerabilities_updated;
        END IF;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                 AND table_name = 'vulnerabilities' AND column_name = 'scanner_severity'
                 AND is_nullable = 'YES') THEN
        ALTER TABLE vulnerabilities ALTER COLUMN scanner_severity SET NOT NULL;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerabilities' AND column_name = 'severity_source') THEN
        ALTER TABLE vulnerabilities ADD COLUMN severity_source text NOT NULL DEFAULT 'SCANNER'
            CHECK (severity_source IN ('SCANNER', 'RULE', 'MANUAL'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerabilities' AND column_name = 'severity_rule_id') THEN
        ALTER TABLE vulnerabilities ADD COLUMN severity_rule_id text;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerabilities' AND column_name = 'severity_reason') THEN
        ALTER TABLE vulnerabilities ADD COLUMN severity_reason text;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerabilities' AND column_name = 'severity_adjusted_at') THEN
        ALTER TABLE vulnerabilities ADD COLUMN severity_adjusted_at iso_ts;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerabilities' AND column_name = 'rule_tags') THEN
        ALTER TABLE vulnerabilities ADD COLUMN rule_tags text[] NOT NULL DEFAULT '{}';
    END IF;
END $$;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.vulnerabilities'::regclass
                      AND conname = 'vuln_manual_has_reason') THEN
        ALTER TABLE vulnerabilities ADD CONSTRAINT vuln_manual_has_reason
            CHECK (severity_source <> 'MANUAL' OR severity_reason IS NOT NULL);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.vulnerabilities'::regclass
                      AND conname = 'vuln_sev_rule_fk') THEN
        ALTER TABLE vulnerabilities ADD CONSTRAINT vuln_sev_rule_fk
            FOREIGN KEY (severity_rule_id, tenant_id)
            REFERENCES vuln_severity_rules (id, tenant_id) ON DELETE SET NULL (severity_rule_id);
    END IF;
    IF to_regclass('public.ix_vuln_scanner_severity') IS NULL THEN
        CREATE INDEX ix_vuln_scanner_severity ON vulnerabilities (tenant_id, scanner_severity);
    END IF;
END $$;

-- ── vulnerability_occurrences: the grade that applied at that scan ──────────────────────

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerability_occurrences' AND column_name = 'adjusted_severity') THEN
        ALTER TABLE vulnerability_occurrences ADD COLUMN adjusted_severity text
            CHECK (adjusted_severity IS NULL OR adjusted_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerability_occurrences' AND column_name = 'severity_rule_id') THEN
        ALTER TABLE vulnerability_occurrences ADD COLUMN severity_rule_id text;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vulnerability_occurrences' AND column_name = 'severity_reason') THEN
        ALTER TABLE vulnerability_occurrences ADD COLUMN severity_reason text;
    END IF;
END $$;

-- ── vuln_scan_targets: where the target sits ────────────────────────────────────────────

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                     AND table_name = 'vuln_scan_targets' AND column_name = 'exposure') THEN
        ALTER TABLE vuln_scan_targets ADD COLUMN exposure text
            CHECK (exposure IS NULL OR exposure IN ('INTERNET', 'DMZ', 'INTERNAL'));
    END IF;
END $$;

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads it) ────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_severity_rules TO app_rw;
    END IF;
END $$;

ALTER TABLE vuln_severity_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE vuln_severity_rules FORCE ROW LEVEL SECURITY;

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies
                    WHERE schemaname = 'public' AND tablename = 'vuln_severity_rules'
                      AND policyname = 'tenant_isolation') THEN
        CREATE POLICY tenant_isolation ON vuln_severity_rules
            USING (tenant_id = current_tenant())
            WITH CHECK (tenant_id = current_tenant());
    END IF;
END $$;
