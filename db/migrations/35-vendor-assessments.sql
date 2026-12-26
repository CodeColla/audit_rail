-- #35 — vendor assessments: reusable questionnaire templates, a token link the vendor answers
-- without an account, scoring, review, and the findings / tasks a decision opens. Hand-applied;
-- there is no migration tool.
--
-- Run it on a 1.4.0 database, as the SCHEMA OWNER (or a superuser), in the 1.5.0 order (34, 35)
-- before the 1.5.0 API starts. It is independent of 34, so either order works. It refuses to run
-- as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/35-vendor-assessments.sql
--
-- What it does:
--   1. Widens files.purpose to allow 'VENDOR_UPLOAD', keeping all four values. purpose is a
--      security boundary (see the files table in db/schema.sql): the public vendor route only
--      ever serves or deletes rows with this purpose, which only its own upload path creates.
--   2. Nine new tenant tables: vendor_questionnaire_templates, vendor_questionnaire_template_items,
--      vendor_profiles, vendor_questionnaires, vendor_questionnaire_answers,
--      vendor_questionnaire_files, vendor_questionnaire_findings, vendor_assessment_tasks and
--      vendor_reassessment_marks, with their indexes and set_updated_at triggers.
--   3. Grants for app_rw (tables, and any sequence they own: none today), ENABLE + FORCE
--      row-level security and a tenant_isolation policy on every new table, so it does not rely
--      on 25 being re-run afterwards. FORCE is safe: the public route binds the tenant from the
--      URL and looks sha256(token) up UNDER RLS (the #56 pattern); no SECURITY DEFINER function
--      reads these tables. If one ever does, FORCE must come off that table.
--
-- It alters no other existing table (third_parties and third_party_assessments are untouched:
-- a decision writes into the existing assessment row), creates no view and no function, and
-- adds no permission: vendor assessments reuse the third_parties module.
--
-- Safe to run more than once: every statement is guarded, and a second run changes nothing.
-- main.py refuses to start against a database that lacks these tables.
--
-- Mirrors the "1.5.0 #35" section of db/schema.sql (and its files.purpose CHECK). If you change
-- one, change the other.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'third_parties'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 35-vendor-assessments.sql as the schema owner: % does not own the schema', current_user;
    END IF;
    IF to_regclass('public.answer_library_entries') IS NULL OR to_regclass('public.agent_enrollments') IS NULL THEN
        RAISE EXCEPTION 'run 35-vendor-assessments.sql on a 1.4.0 database: apply the 1.2.0-1.4.0 migrations first';
    END IF;
END $$;

-- ── files.purpose: allow VENDOR_UPLOAD ─────────────────────────────────────────────────
-- Replaced only when the current definition lacks the value, so a rerun is silent. A database
-- that gained `purpose` by hand (main.py's _REQUIRED_COLUMNS hint) may have no CHECK at all;
-- it gets one here too.

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'public.files'::regclass AND conname = 'files_purpose_check'
                      AND pg_get_constraintdef(oid) LIKE '%VENDOR_UPLOAD%') THEN
        ALTER TABLE files DROP CONSTRAINT IF EXISTS files_purpose_check;
        ALTER TABLE files ADD CONSTRAINT files_purpose_check
            CHECK (purpose IN ('GENERIC', 'DOC_IMAGE', 'AGENT_PACKAGE', 'VENDOR_UPLOAD'));
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS vendor_questionnaire_templates (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name               text NOT NULL CHECK (length(btrim(name)) > 0),
    description        text,
    version_label      text NOT NULL DEFAULT 'v1',
    status             text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'ACTIVE', 'ARCHIVED')),
    intro_text         text,
    -- api/domain/scoring.py's shape; {} = the vendor defaults in api/domain/vendor_scoring.py.
    scoring_config     jsonb NOT NULL DEFAULT '{}'::jsonb,
    origin             text NOT NULL DEFAULT 'MANUAL'
                       CHECK (origin IN ('MANUAL', 'IMPORT', 'AUDIT_TEMPLATE', 'STARTER')),
    source_template_id text,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, name, version_label),
    CONSTRAINT vqt_source_fk FOREIGN KEY (source_template_id, tenant_id)
        REFERENCES templates (id, tenant_id) ON DELETE SET NULL (source_template_id)
);

CREATE TABLE IF NOT EXISTS vendor_questionnaire_template_items (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    template_id        text NOT NULL,
    section            text,
    number             text,
    text               text NOT NULL CHECK (length(btrim(text)) > 0),
    guidance           text,
    response_scale     text[] NOT NULL DEFAULT '{yes,partial,no,na}',
    fail_values        text[] NOT NULL DEFAULT '{no}',
    weight             numeric(5,2) NOT NULL DEFAULT 1 CHECK (weight > 0),
    is_critical        boolean NOT NULL DEFAULT false,
    evidence_requested boolean NOT NULL DEFAULT false,
    control_id         text,
    sort_order         integer NOT NULL DEFAULT 0,
    UNIQUE (id, tenant_id),
    CONSTRAINT vqti_fail_in_scale CHECK (fail_values <@ response_scale),
    CONSTRAINT vqti_template_fk FOREIGN KEY (template_id, tenant_id)
        REFERENCES vendor_questionnaire_templates (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vqti_control_fk FOREIGN KEY (control_id, tenant_id)
        REFERENCES controls (id, tenant_id) ON DELETE SET NULL (control_id)
);

-- Tier override and cadence. No row = the computed tier and its default cadence.
CREATE TABLE IF NOT EXISTS vendor_profiles (
    third_party_id           text PRIMARY KEY,
    tenant_id                text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    tier_override            smallint CHECK (tier_override BETWEEN 1 AND 3),
    override_reason          text,
    reassess_months_override integer CHECK (reassess_months_override BETWEEN 1 AND 60),
    default_template_id      text,
    updated_by_user_id       text REFERENCES users(id) ON DELETE SET NULL,
    updated_at               iso_ts NOT NULL DEFAULT now_iso(),
    CONSTRAINT vp_override_has_reason
        CHECK (tier_override IS NULL OR length(btrim(coalesce(override_reason, ''))) > 0),
    CONSTRAINT vp_tp_fk FOREIGN KEY (third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vp_template_fk FOREIGN KEY (default_template_id, tenant_id)
        REFERENCES vendor_questionnaire_templates (id, tenant_id) ON DELETE SET NULL (default_template_id)
);

-- One questionnaire per review; third_party_assessment_id is THE existing outcome row. The
-- raw token exists only in the link the API hands back once; token_hash is sha256 hex. The API
-- also checks that the assessment belongs to third_party_id (a composite FK would need a new
-- UNIQUE on third_party_assessments, which this release does not alter).
CREATE TABLE IF NOT EXISTS vendor_questionnaires (
    id                        text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                 text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    third_party_id            text NOT NULL,
    third_party_assessment_id text NOT NULL,
    template_id               text,
    template_name             text NOT NULL,
    scoring_config            jsonb NOT NULL,
    status                    text NOT NULL DEFAULT 'DRAFT'
                              CHECK (status IN ('DRAFT', 'SENT', 'SUBMITTED', 'REVIEWED', 'CANCELLED')),
    respondent_name           text,
    respondent_email          email_addr,
    delivery                  text CHECK (delivery IN ('COPY_LINK', 'EMAIL')),
    token_hash                text UNIQUE,
    token_issued_at           iso_ts,
    expires_at                iso_ts,
    token_revoked_at          iso_ts,
    send_count                integer NOT NULL DEFAULT 0 CHECK (send_count >= 0),
    first_opened_at           iso_ts,
    last_saved_at             iso_ts,
    submitted_at              iso_ts,
    submitted_ip              inet,
    submitter_name            text,
    submitter_email           text,
    attestation_text          text,
    score_pct                 integer CHECK (score_pct BETWEEN 0 AND 100),
    verdict                   text,
    failed_item_count         integer,
    reviewed_at               iso_ts,
    reviewed_by_user_id       text REFERENCES users(id) ON DELETE SET NULL,
    review_notes              text,
    created_by_user_id        text REFERENCES users(id) ON DELETE SET NULL,
    created_at                iso_ts NOT NULL DEFAULT now_iso(),
    updated_at                iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT vq_sent_has_token
        CHECK (status <> 'SENT' OR (token_hash IS NOT NULL AND expires_at IS NOT NULL)),
    -- A staff-filled questionnaire that was never sent (delivery NULL) may skip SENT.
    CONSTRAINT vq_submitted_shape
        CHECK (status NOT IN ('SUBMITTED', 'REVIEWED') OR submitted_at IS NOT NULL OR delivery IS NULL),
    CONSTRAINT vq_reviewed_shape
        CHECK (status <> 'REVIEWED' OR (reviewed_at IS NOT NULL AND reviewed_by_user_id IS NOT NULL)),
    CONSTRAINT vq_tp_fk FOREIGN KEY (third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vq_assessment_fk FOREIGN KEY (third_party_assessment_id, tenant_id)
        REFERENCES third_party_assessments (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vq_template_fk FOREIGN KEY (template_id, tenant_id)
        REFERENCES vendor_questionnaire_templates (id, tenant_id) ON DELETE SET NULL (template_id)
);

-- One row per question, snapshotted from the template at creation, so editing or deleting
-- the template never changes a questionnaire already in a vendor's hands.
CREATE TABLE IF NOT EXISTS vendor_questionnaire_answers (
    id                      text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id               text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    questionnaire_id        text NOT NULL,
    template_item_id        text,
    section                 text,
    number                  text,
    text                    text NOT NULL,
    guidance                text,
    response_scale          text[] NOT NULL,
    fail_values             text[] NOT NULL,
    weight                  numeric(5,2) NOT NULL,
    is_critical             boolean NOT NULL,
    evidence_requested      boolean NOT NULL,
    control_id              text,
    sort_order              integer NOT NULL,
    value                   text,
    comment                 text CHECK (length(comment) <= 4000),
    answered_by             text CHECK (answered_by IN ('VENDOR', 'STAFF')),
    answered_by_user_id     text REFERENCES users(id) ON DELETE SET NULL,
    answered_at             iso_ts,
    answer_library_entry_id text,
    review_status           text NOT NULL DEFAULT 'PENDING'
                            CHECK (review_status IN ('PENDING', 'ACCEPTED', 'NEEDS_INFO', 'REJECTED')),
    reviewer_note           text,
    is_failed               boolean,
    UNIQUE (id, tenant_id),
    CONSTRAINT vqa_value_in_scale CHECK (value IS NULL OR value = ANY (response_scale)),
    CONSTRAINT vqa_vq_fk FOREIGN KEY (questionnaire_id, tenant_id)
        REFERENCES vendor_questionnaires (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vqa_item_fk FOREIGN KEY (template_item_id, tenant_id)
        REFERENCES vendor_questionnaire_template_items (id, tenant_id) ON DELETE SET NULL (template_item_id),
    CONSTRAINT vqa_control_fk FOREIGN KEY (control_id, tenant_id)
        REFERENCES controls (id, tenant_id) ON DELETE SET NULL (control_id),
    CONSTRAINT vqa_library_fk FOREIGN KEY (answer_library_entry_id, tenant_id)
        REFERENCES answer_library_entries (id, tenant_id) ON DELETE SET NULL (answer_library_entry_id)
);

-- Files a vendor (or staff) attached. The blob is a files row with purpose VENDOR_UPLOAD, the
-- only purpose the public vendor route will touch; "promote to evidence" re-files the bytes as
-- a GENERIC evidence row and records it here (SET NULL: deleting that evidence must not 500).
CREATE TABLE IF NOT EXISTS vendor_questionnaire_files (
    id               text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    questionnaire_id text NOT NULL,
    answer_id        text,
    file_id          text NOT NULL,
    uploaded_by      text NOT NULL CHECK (uploaded_by IN ('VENDOR', 'STAFF')),
    evidence_id      text,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT vqf_vq_fk FOREIGN KEY (questionnaire_id, tenant_id)
        REFERENCES vendor_questionnaires (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vqf_answer_fk FOREIGN KEY (answer_id, tenant_id)
        REFERENCES vendor_questionnaire_answers (id, tenant_id) ON DELETE SET NULL (answer_id),
    CONSTRAINT vqf_file_fk FOREIGN KEY (file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT vqf_ev_fk FOREIGN KEY (evidence_id, tenant_id)
        REFERENCES evidence (id, tenant_id) ON DELETE SET NULL (evidence_id)
);

-- The finding a failed critical answer opened (one per answer). No column is added to
-- findings (v_assessment_findings is an `f.*` view checked at boot): this is the link.
CREATE TABLE IF NOT EXISTS vendor_questionnaire_findings (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    questionnaire_id text NOT NULL,
    answer_id        text NOT NULL,
    finding_id       text NOT NULL,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (answer_id, finding_id),
    CONSTRAINT vqfd_vq_fk FOREIGN KEY (questionnaire_id, tenant_id)
        REFERENCES vendor_questionnaires (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vqfd_answer_fk FOREIGN KEY (answer_id, tenant_id)
        REFERENCES vendor_questionnaire_answers (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vqfd_finding_fk FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE
);

-- Remediation tasks a PASS_WITH_ACTIONS decision opened, and the one reassessment task the
-- reassessment job opens 30 days before an assessment expires (uq_vat_reassess).
CREATE TABLE IF NOT EXISTS vendor_assessment_tasks (
    tenant_id                 text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    task_id                   text PRIMARY KEY,
    third_party_id            text NOT NULL,
    third_party_assessment_id text,
    answer_id                 text,
    kind                      text NOT NULL CHECK (kind IN ('REMEDIATION', 'REASSESSMENT')),
    created_at                iso_ts NOT NULL DEFAULT now_iso(),
    CONSTRAINT vat_task_fk FOREIGN KEY (task_id, tenant_id)
        REFERENCES tasks (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vat_tp_fk FOREIGN KEY (third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vat_asm_fk FOREIGN KEY (third_party_assessment_id, tenant_id)
        REFERENCES third_party_assessments (id, tenant_id) ON DELETE SET NULL (third_party_assessment_id),
    CONSTRAINT vat_answer_fk FOREIGN KEY (answer_id, tenant_id)
        REFERENCES vendor_questionnaire_answers (id, tenant_id) ON DELETE SET NULL (answer_id)
);

-- Each (assessment, expiry date, threshold) reminds once. A new expiry starts a fresh cycle.
CREATE TABLE IF NOT EXISTS vendor_reassessment_marks (
    tenant_id                 text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    third_party_assessment_id text NOT NULL,
    expires_at                iso_ts NOT NULL,
    threshold_days            smallint NOT NULL CHECK (threshold_days IN (60, 30, 0)),
    notified_at               iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (third_party_assessment_id, expires_at, threshold_days),
    CONSTRAINT vrm_asm_fk FOREIGN KEY (third_party_assessment_id, tenant_id)
        REFERENCES third_party_assessments (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE UNIQUE INDEX IF NOT EXISTS uq_vq_open_per_assessment ON vendor_questionnaires (third_party_assessment_id)
    WHERE status IN ('DRAFT', 'SENT', 'SUBMITTED');
CREATE INDEX IF NOT EXISTS ix_vq_tp ON vendor_questionnaires (tenant_id, third_party_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_vq_status ON vendor_questionnaires (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_vq_live_token ON vendor_questionnaires (tenant_id, expires_at)
    WHERE status = 'SENT' AND token_revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_vqti_template ON vendor_questionnaire_template_items (template_id, sort_order);
CREATE INDEX IF NOT EXISTS ix_vqa_vq ON vendor_questionnaire_answers (questionnaire_id, sort_order);
CREATE INDEX IF NOT EXISTS ix_vqf_vq ON vendor_questionnaire_files (questionnaire_id);
CREATE INDEX IF NOT EXISTS ix_vqf_ev ON vendor_questionnaire_files (evidence_id);
CREATE INDEX IF NOT EXISTS ix_vqfd_finding ON vendor_questionnaire_findings (finding_id);
CREATE INDEX IF NOT EXISTS ix_vat_tp ON vendor_assessment_tasks (third_party_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vat_reassess ON vendor_assessment_tasks (third_party_assessment_id)
    WHERE kind = 'REASSESSMENT';

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
            ('trg_vqt_updated', 'vendor_questionnaire_templates'),
            ('trg_vq_updated', 'vendor_questionnaires'),
            ('trg_vendor_profiles_updated', 'vendor_profiles')) AS v(tg, tbl)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = r.tg
                          AND tgrelid = format('public.%I', r.tbl)::regclass) THEN
            EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON %I '
                           'FOR EACH ROW EXECUTE FUNCTION set_updated_at()', r.tg, r.tbl);
        END IF;
    END LOOP;
END $$;

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads these) ────

DO $$
DECLARE s text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON vendor_questionnaire_templates,
              vendor_questionnaire_template_items, vendor_profiles, vendor_questionnaires,
              vendor_questionnaire_answers, vendor_questionnaire_files,
              vendor_questionnaire_findings, vendor_assessment_tasks,
              vendor_reassessment_marks TO app_rw;
        -- Any sequence these tables own (none today: their keys are text uuids).
        FOR s IN SELECT seq.relname FROM pg_class seq
                   JOIN pg_depend d ON d.objid = seq.oid AND d.deptype IN ('a', 'i')
                   JOIN pg_class tbl ON tbl.oid = d.refobjid
                  WHERE seq.relkind = 'S'
                    AND tbl.relname IN ('vendor_questionnaire_templates',
                        'vendor_questionnaire_template_items', 'vendor_profiles',
                        'vendor_questionnaires', 'vendor_questionnaire_answers',
                        'vendor_questionnaire_files', 'vendor_questionnaire_findings',
                        'vendor_assessment_tasks', 'vendor_reassessment_marks')
        LOOP
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %I TO app_rw', s);
        END LOOP;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['vendor_questionnaire_templates', 'vendor_questionnaire_template_items',
                             'vendor_profiles', 'vendor_questionnaires', 'vendor_questionnaire_answers',
                             'vendor_questionnaire_files', 'vendor_questionnaire_findings',
                             'vendor_assessment_tasks', 'vendor_reassessment_marks']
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
