-- #66 — Risk assessment upgrades: methodology, heatmap, treatment actions, periodic review and
-- the approval workflow. Hand-applied; there is no migration tool.
--
-- Run it on a 1.3.0 database, in the 1.4.0 order (36, 66, 67, 68, 69, 56, 70, 37), before the
-- 1.4.0 API starts. Files here are named after their issue, not numbered in run order. It adds
-- the approval/review columns to `risks` (every existing risk starts as DRAFT) and creates six
-- tables:
--
--   risk_methodologies, risk_scale_levels, risk_bands, risk_treatment_actions,
--   risk_reviews (append-only), risk_approval_events (append-only)
--
-- It creates no view and no SECURITY DEFINER function. It grants app_rw and puts row-level
-- security and the tenant_isolation policy on its own tables itself, so it does not rely on 25
-- being re-run afterwards.
--
-- RUN IT AS THE SCHEMA OWNER (or a superuser), like every migration here. The role backfill at
-- the end must see every organisation's roles; it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/66-risk-assessment.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks these columns and tables.
--
-- Mirrors the "1.4.0 #66" section of db/schema.sql. If you change one, change the other. The
-- permission backfill is data only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 66-risk-assessment.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── risks: approval and review columns ─────────────────────────────────────────────────

-- Checked against the catalog rather than ADD COLUMN IF NOT EXISTS, so a rerun is silent
-- (no NOTICE per column) and the output of a real run shows only what changed.
DO $$ DECLARE c record; BEGIN
  FOR c IN SELECT * FROM (VALUES
      ('approval_status',         'text NOT NULL DEFAULT ''DRAFT'''),
      ('submitted_at',            'iso_ts'),
      ('submitted_by_user_id',    'text'),
      ('approved_at',             'iso_ts'),
      ('approved_by_user_id',     'text'),
      ('approval_comment',        'text'),
      ('review_frequency_months', 'smallint'),
      ('last_reviewed_at',        'iso_ts'),
      ('review_reminded_for',     'iso_ts')) AS v(col, typ)
  LOOP
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'risks' AND column_name = c.col) THEN
      EXECUTE format('ALTER TABLE risks ADD COLUMN %I %s', c.col, c.typ);
    END IF;
  END LOOP;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'risks_approval_status_check') THEN
        ALTER TABLE risks ADD CONSTRAINT risks_approval_status_check
            CHECK (approval_status IN ('DRAFT', 'SUBMITTED', 'APPROVED', 'ACCEPTED'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'risks_submitted_by_user_id_fkey') THEN
        ALTER TABLE risks ADD CONSTRAINT risks_submitted_by_user_id_fkey
            FOREIGN KEY (submitted_by_user_id) REFERENCES users (id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'risks_approved_by_user_id_fkey') THEN
        ALTER TABLE risks ADD CONSTRAINT risks_approved_by_user_id_fkey
            FOREIGN KEY (approved_by_user_id) REFERENCES users (id);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'risks_review_frequency_months_check') THEN
        ALTER TABLE risks ADD CONSTRAINT risks_review_frequency_months_check
            CHECK (review_frequency_months > 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'risks_approved_needs_who') THEN
        ALTER TABLE risks ADD CONSTRAINT risks_approved_needs_who
            CHECK (approval_status NOT IN ('APPROVED', 'ACCEPTED')
                   OR (approved_at IS NOT NULL AND approved_by_user_id IS NOT NULL));
    END IF;
END $$;

-- ── new tables ──────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS risk_methodologies (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE RESTRICT,
    matrix_size        smallint NOT NULL DEFAULT 5 CHECK (matrix_size = 5),
    appetite_max_score smallint NOT NULL DEFAULT 8 CHECK (appetite_max_score BETWEEN 1 AND 25),
    updated_by_user_id text REFERENCES users(id),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);

CREATE TABLE IF NOT EXISTS risk_scale_levels (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    axis       text NOT NULL CHECK (axis IN ('LIKELIHOOD', 'IMPACT')),
    level      smallint NOT NULL CHECK (level BETWEEN 1 AND 5),
    label      text NOT NULL,
    definition text,
    PRIMARY KEY (tenant_id, axis, level)
);

CREATE TABLE IF NOT EXISTS risk_bands (
    tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    band      text NOT NULL CHECK (band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    min_score smallint NOT NULL,
    max_score smallint NOT NULL,
    colour    text NOT NULL CHECK (colour ~ '^#[0-9a-fA-F]{6}$'),
    PRIMARY KEY (tenant_id, band),
    CHECK (1 <= min_score AND min_score <= max_score AND max_score <= 25)
);

CREATE TABLE IF NOT EXISTS risk_treatment_actions (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    risk_id             text NOT NULL,
    title               text NOT NULL,
    description         text,
    owner_person_id     text,
    due_at              iso_ts,
    status              text NOT NULL DEFAULT 'PLANNED'
                            CHECK (status IN ('PLANNED', 'IN_PROGRESS', 'DONE', 'CANCELLED')),
    completed_at        iso_ts,
    completion_note     text,
    evidence_id         text,
    task_id             text,
    overdue_notified_at iso_ts,
    created_by_user_id  text REFERENCES users(id),
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT rta_done_has_completed_at CHECK (status <> 'DONE' OR completed_at IS NOT NULL),
    FOREIGN KEY (risk_id, tenant_id)         REFERENCES risks    (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people   (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (evidence_id, tenant_id)     REFERENCES evidence (id, tenant_id) ON DELETE SET NULL (evidence_id),
    FOREIGN KEY (task_id, tenant_id)         REFERENCES tasks    (id, tenant_id) ON DELETE SET NULL (task_id)
);

-- Person and user references are RESTRICT, never SET NULL: SET NULL is an UPDATE, which the
-- immutability trigger refuses.
CREATE TABLE IF NOT EXISTS risk_reviews (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    risk_id             text NOT NULL,
    reviewed_at         iso_ts NOT NULL,
    reviewer_person_id  text,
    reviewer_user_id    text REFERENCES users(id),
    inherent_likelihood smallint,
    inherent_impact     smallint,
    inherent_score      smallint,
    inherent_band       text,
    residual_likelihood smallint,
    residual_impact     smallint,
    residual_score      smallint,
    residual_band       text,
    treatment           text,
    status              text,
    approval_status     text,
    outcome             text NOT NULL DEFAULT 'NO_CHANGE'
                            CHECK (outcome IN ('NO_CHANGE', 'RESCORED', 'CLOSED', 'ESCALATED')),
    notes               text,
    next_review_at      iso_ts,
    before_scores       jsonb NOT NULL DEFAULT '{}',
    actions_snapshot    jsonb NOT NULL DEFAULT '[]',
    seq                 bigserial NOT NULL,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (risk_id, tenant_id)            REFERENCES risks  (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (reviewer_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS risk_approval_events (
    id            text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    risk_id       text NOT NULL,
    action        text NOT NULL CHECK (action IN ('SUBMITTED', 'APPROVED', 'ACCEPTED', 'RETURNED', 'RESET')),
    from_status   text,
    to_status     text,
    actor_user_id text NOT NULL REFERENCES users(id),
    comment       text,
    created_at    iso_ts NOT NULL DEFAULT now_iso(),
    seq           bigserial NOT NULL,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (risk_id, tenant_id) REFERENCES risks (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

DO $$ BEGIN
    IF to_regclass('public.ix_rta_open') IS NULL THEN
        CREATE INDEX ix_rta_open ON risk_treatment_actions (tenant_id, due_at)
            WHERE status IN ('PLANNED', 'IN_PROGRESS');
    END IF;
    IF to_regclass('public.ix_rta_risk') IS NULL THEN
        CREATE INDEX ix_rta_risk ON risk_treatment_actions (risk_id);
    END IF;
    IF to_regclass('public.ix_risk_reviews_risk') IS NULL THEN
        CREATE INDEX ix_risk_reviews_risk ON risk_reviews (risk_id, reviewed_at DESC, seq DESC);
    END IF;
    IF to_regclass('public.ix_risk_approval_events_risk') IS NULL THEN
        CREATE INDEX ix_risk_approval_events_risk ON risk_approval_events (risk_id, seq);
    END IF;
    IF to_regclass('public.ix_risks_approval') IS NULL THEN
        CREATE INDEX ix_risks_approval ON risks (tenant_id, approval_status);
    END IF;
END $$;

-- ── triggers (DROP + CREATE, so a rerun leaves exactly one of each) ─────────────────────

DROP TRIGGER IF EXISTS trg_risk_methodologies_updated ON risk_methodologies;
CREATE TRIGGER trg_risk_methodologies_updated BEFORE UPDATE ON risk_methodologies
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
DROP TRIGGER IF EXISTS trg_risk_treatment_actions_updated ON risk_treatment_actions;
CREATE TRIGGER trg_risk_treatment_actions_updated BEFORE UPDATE ON risk_treatment_actions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: both cascade from risks (the M6 rule, see deny_update()).
DROP TRIGGER IF EXISTS trg_risk_reviews_immutable ON risk_reviews;
CREATE TRIGGER trg_risk_reviews_immutable BEFORE UPDATE ON risk_reviews
    FOR EACH ROW EXECUTE FUNCTION deny_update();
DROP TRIGGER IF EXISTS trg_risk_approval_events_immutable ON risk_approval_events;
CREATE TRIGGER trg_risk_approval_events_immutable BEFORE UPDATE ON risk_approval_events
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- ── row-level security and grants (same shape as 25: ENABLE, never FORCE) ──────────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
           ON risks, risk_methodologies, risk_scale_levels, risk_bands, risk_treatment_actions,
              risk_reviews, risk_approval_events TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE risk_reviews_seq_seq, risk_approval_events_seq_seq TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['risks', 'risk_methodologies', 'risk_scale_levels', 'risk_bands',
                           'risk_treatment_actions', 'risk_reviews', 'risk_approval_events']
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

-- ── RBAC: risks.approve on every organisation's Admin system role ──────────────────────
-- Approving, accepting and returning risks and editing the methodology are Admin acts; Editor
-- keeps view/add/edit (EDITOR_EXCLUDED) and Viewer keeps view. The Super Admin needs no rows.
-- Custom roles are left alone: an admin ticks the action on the Roles screen.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'risks', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'approve')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
