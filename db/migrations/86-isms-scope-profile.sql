-- #86 — customer ISMS scope & SoA profile: a scope questionnaire with per-site premises, an
-- append-only revision history, applicability rules keyed by clause ref and control code, sector
-- presets, and reviewable SoA proposals that a person applies. Hand-applied; there is no
-- migration tool.
--
-- Run it on a 1.5.0 database, as the SCHEMA OWNER (or a superuser), in the 1.6.0 order
-- (96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92) before the 1.6.0 API starts. It depends
-- only on 29 (statements_of_applicability, applicability_statements), so its place in that
-- order is a convention, not a dependency. It refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/86-isms-scope-profile.sql
--
-- What it does:
--   1. Seven new tenant tables: scope_profiles, scope_premises, scope_profile_revisions,
--      scope_applicability_rules, soa_proposals, soa_proposal_items and scope_presets, with their
--      indexes, set_updated_at triggers, and deny_update() on scope_profile_revisions (append-only).
--   2. Grants for app_rw (tables, and the scope_profile_revisions seq sequence), ENABLE + FORCE
--      row-level security and a tenant_isolation policy on every new table, so it does not rely
--      on 25 being re-run afterwards. FORCE is safe: no SECURITY DEFINER function reads these
--      tables. If one ever does, FORCE must come off that table.
--
-- It alters no existing table (frameworks, framework_clauses, statements_of_applicability,
-- applicability_statements and controls are untouched: a proposal writes into the existing rows
-- only when a person applies it), creates no view and no function, and adds no permission or
-- lookup: the module reuses the soa permissions. Built-in rules are seeded lazily by the API.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks these tables.
--
-- Mirrors the "1.6.0 #86" section of db/schema.sql. If you change one, change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'statements_of_applicability'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 86-isms-scope-profile.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.vendor_questionnaires') IS NULL OR to_regclass('public.processing_activities') IS NULL
       OR NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public'
                       AND table_name = 'applicability_statements' AND column_name = 'updated_by_user_id') THEN
        RAISE EXCEPTION 'run 86-isms-scope-profile.sql on a 1.5.0 database: apply the 1.2.0-1.5.0 migrations first';
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS scope_profiles (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    -- keyed by api/domain/scope_catalog.py question keys, so questions evolve without DDL
    answers              jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(answers) = 'object'),
    -- derived from answers + premises on every save (scope_catalog.derive_facts), for querying
    facts                text[] NOT NULL DEFAULT '{}',
    scope_statement      text,
    exclusions_note      text,
    status               text NOT NULL DEFAULT 'NOT_STARTED'
                         CHECK (status IN ('NOT_STARTED', 'DRAFT', 'CONFIRMED')),
    skipped_at           iso_ts,
    confirmed_at         iso_ts,
    confirmed_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    preset_key           text,
    updated_by_user_id   text REFERENCES users(id) ON DELETE SET NULL,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (tenant_id),
    UNIQUE (id, tenant_id),
    CONSTRAINT sp_confirmed_shape CHECK (status <> 'CONFIRMED' OR confirmed_at IS NOT NULL)
);

-- Per-site scoping: an excluded site must say why (it is printed in the exported SoA).
CREATE TABLE IF NOT EXISTS scope_premises (
    id               text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    profile_id       text NOT NULL,
    name             text NOT NULL CHECK (length(btrim(name)) > 0),
    city             text,
    country          text CHECK (country ~ '^[A-Z]{2}$'),
    kind             text NOT NULL DEFAULT 'OFFICE'
                     CHECK (kind IN ('OFFICE', 'PLANT', 'DATA_CENTRE', 'WAREHOUSE', 'BRANCH',
                                     'REMOTE_HUB', 'OTHER')),
    headcount        integer CHECK (headcount >= 0),
    in_isms_scope    boolean NOT NULL DEFAULT true,
    it_operations    boolean NOT NULL DEFAULT false,
    exclusion_reason text,
    sort_order       integer NOT NULL DEFAULT 0,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    updated_at       iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT spr_excluded_needs_reason
        CHECK (in_isms_scope OR length(btrim(coalesce(exclusion_reason, ''))) > 0),
    CONSTRAINT spr_profile_fk FOREIGN KEY (profile_id, tenant_id)
        REFERENCES scope_profiles (id, tenant_id) ON DELETE CASCADE
);

-- The in-module audit history: one snapshot per save, append-only (deny_update below). It is
-- here rather than only in activity_log because GET /activity needs reports.view, which an SoA
-- holder may not have. changed_by is RESTRICT, not SET NULL: a SET NULL is an UPDATE, which
-- the trigger refuses, and the API never deletes users.
CREATE TABLE IF NOT EXISTS scope_profile_revisions (
    seq                bigserial PRIMARY KEY,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    profile_id         text NOT NULL,
    revision_no        integer NOT NULL CHECK (revision_no > 0),
    answers            jsonb NOT NULL,
    premises           jsonb NOT NULL DEFAULT '[]'::jsonb,
    facts              text[] NOT NULL DEFAULT '{}',
    scope_statement    text,
    exclusions_note    text,
    status             text NOT NULL,
    changed_by_user_id text REFERENCES users(id) ON DELETE RESTRICT,
    change_note        text,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (seq, tenant_id),
    UNIQUE (profile_id, revision_no),
    CONSTRAINT spv_profile_fk FOREIGN KEY (profile_id, tenant_id)
        REFERENCES scope_profiles (id, tenant_id) ON DELETE CASCADE
);

-- "Clause / control X needs these facts". Keyed by clause ref and control code, not by id:
-- frameworks and the control library are per-tenant copies matched by code (control_library.F).
-- Built-ins come from api/domain/scope_rules.py, seeded lazily; they can be disabled, not deleted.
CREATE TABLE IF NOT EXISTS scope_applicability_rules (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    target_kind        text NOT NULL CHECK (target_kind IN ('CLAUSE', 'CONTROL')),
    framework_code     text,
    target_ref         text NOT NULL CHECK (length(btrim(target_ref)) > 0),
    -- {"any": [fact, ...], "all": [...], "none": [...]}, validated in scope_rules.validate_condition
    condition          jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(condition) = 'object'),
    na_justification   text NOT NULL CHECK (length(btrim(na_justification)) > 0),
    enabled            boolean NOT NULL DEFAULT true,
    source             text NOT NULL DEFAULT 'CUSTOM' CHECK (source IN ('BUILTIN', 'CUSTOM')),
    builtin_key        text,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT sar_framework_iff_clause CHECK ((target_kind = 'CLAUSE') = (framework_code IS NOT NULL)),
    CONSTRAINT sar_builtin_has_key CHECK ((source = 'BUILTIN') = (builtin_key IS NOT NULL))
);

-- A reviewable proposal for one framework's SoA (its clauses) plus the control library.
-- Nothing in applicability_statements or controls changes until a person applies it.
CREATE TABLE IF NOT EXISTS soa_proposals (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    soa_id              text NOT NULL,
    profile_revision_id bigint NOT NULL,
    status              text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'APPLIED', 'DISCARDED')),
    summary             jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
    applied_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
    applied_at          iso_ts,
    discarded_at        iso_ts,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT sop_applied_shape CHECK (status <> 'APPLIED' OR applied_at IS NOT NULL),
    CONSTRAINT sop_soa_fk FOREIGN KEY (soa_id, tenant_id)
        REFERENCES statements_of_applicability (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT sop_revision_fk FOREIGN KEY (profile_revision_id, tenant_id)
        REFERENCES scope_profile_revisions (seq, tenant_id) ON DELETE RESTRICT
);

-- One row per clause or control a rule speaks about. current_* is the state when the proposal
-- was made; current_set_by_human marks a person's decision, which stays PENDING (a "conflict")
-- until someone accepts the change explicitly. Apply never touches PENDING or REJECTED items.
CREATE TABLE IF NOT EXISTS soa_proposal_items (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    proposal_id            text NOT NULL,
    target_kind            text NOT NULL CHECK (target_kind IN ('CLAUSE', 'CONTROL')),
    clause_id              text,
    control_id             text,
    rule_id                text,
    proposed_applicable    boolean NOT NULL,
    proposed_justification text,
    current_applicable     boolean NOT NULL,
    current_justification  text,
    current_set_by_human   boolean NOT NULL DEFAULT false,
    decision               text NOT NULL DEFAULT 'PENDING'
                           CHECK (decision IN ('PENDING', 'ACCEPTED', 'REJECTED')),
    decided_by_user_id     text REFERENCES users(id) ON DELETE SET NULL,
    decided_at             iso_ts,
    UNIQUE (id, tenant_id),
    CONSTRAINT spi_one_target UNIQUE NULLS NOT DISTINCT (proposal_id, target_kind, clause_id, control_id),
    CONSTRAINT spi_target_shape CHECK (
        (target_kind = 'CLAUSE' AND clause_id IS NOT NULL AND control_id IS NULL)
        OR (target_kind = 'CONTROL' AND control_id IS NOT NULL AND clause_id IS NULL)),
    CONSTRAINT spi_na_needs_reason CHECK (proposed_applicable OR proposed_justification IS NOT NULL),
    CONSTRAINT spi_proposal_fk FOREIGN KEY (proposal_id, tenant_id)
        REFERENCES soa_proposals (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT spi_clause_fk FOREIGN KEY (clause_id, tenant_id)
        REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT spi_control_fk FOREIGN KEY (control_id, tenant_id)
        REFERENCES controls (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT spi_rule_fk FOREIGN KEY (rule_id, tenant_id)
        REFERENCES scope_applicability_rules (id, tenant_id) ON DELETE SET NULL (rule_id)
);

-- Sector presets a tenant saved or imported. Three built-in presets live in scope_catalog.py.
-- They reach other organisations only as an exported JSON file: RLS keeps rows to one tenant.
CREATE TABLE IF NOT EXISTS scope_presets (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name               text NOT NULL CHECK (length(btrim(name)) > 0),
    description        text,
    answers            jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(answers) = 'object'),
    premises           jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(premises) = 'array'),
    scope_statement    text,
    exclusions_note    text,
    rule_overrides     jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(rule_overrides) = 'object'),
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, name)
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE INDEX IF NOT EXISTS ix_scope_premises_profile ON scope_premises (profile_id, sort_order);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sar_target ON scope_applicability_rules
    (tenant_id, target_kind, coalesce(framework_code, ''), target_ref, builtin_key);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sop_open_per_soa ON soa_proposals (soa_id) WHERE status = 'OPEN';
CREATE INDEX IF NOT EXISTS ix_sop_tenant ON soa_proposals (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_spi_clause ON soa_proposal_items (clause_id) WHERE clause_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_spi_control ON soa_proposal_items (control_id) WHERE control_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_spi_rule ON soa_proposal_items (rule_id) WHERE rule_id IS NOT NULL;

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
            ('trg_scope_profiles_updated', 'scope_profiles'),
            ('trg_scope_premises_updated', 'scope_premises'),
            ('trg_sar_updated', 'scope_applicability_rules'),
            ('trg_sop_updated', 'soa_proposals'),
            ('trg_scope_presets_updated', 'scope_presets')) AS v(tg, tbl)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = r.tg
                          AND tgrelid = format('public.%I', r.tbl)::regclass) THEN
            EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I '
                           'FOR EACH ROW EXECUTE FUNCTION set_updated_at()', r.tg, r.tbl);
        END IF;
    END LOOP;
    -- UPDATE denied, DELETE allowed: revisions cascade from their profile (the M6 rule).
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_spv_append_only'
                      AND tgrelid = 'public.scope_profile_revisions'::regclass) THEN
        CREATE TRIGGER trg_spv_append_only BEFORE UPDATE ON scope_profile_revisions
            FOR EACH ROW EXECUTE FUNCTION deny_update();
    END IF;
END $$;

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads these) ────

DO $$
DECLARE s text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON scope_profiles, scope_premises,
              scope_profile_revisions, scope_applicability_rules, soa_proposals,
              soa_proposal_items, scope_presets TO app_rw;
        -- Every sequence these tables own (today: scope_profile_revisions.seq).
        FOR s IN SELECT seq.relname FROM pg_class seq
                   JOIN pg_depend d ON d.objid = seq.oid AND d.deptype IN ('a', 'i')
                   JOIN pg_class tbl ON tbl.oid = d.refobjid
                  WHERE seq.relkind = 'S'
                    AND tbl.relname IN ('scope_profiles', 'scope_premises', 'scope_profile_revisions',
                        'scope_applicability_rules', 'soa_proposals', 'soa_proposal_items',
                        'scope_presets')
        LOOP
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %I TO app_rw', s);
        END LOOP;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['scope_profiles', 'scope_premises', 'scope_profile_revisions',
                             'scope_applicability_rules', 'soa_proposals', 'soa_proposal_items',
                             'scope_presets']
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
