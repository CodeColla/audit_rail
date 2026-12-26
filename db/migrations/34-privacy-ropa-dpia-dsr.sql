-- #34 — privacy registers under Data inventory: RoPA, DPIA (TIA as a kind) and data-subject
-- rights requests, for GDPR and India's DPDP Act. Hand-applied; there is no migration tool.
--
-- Creates thirteen tables:
--
--   privacy_deadline_policies          per-organisation, per-regime rights-request deadlines
--   processing_activities              the record of processing activities (RoPA, GDPR Art. 30)
--   processing_activity_data_items     which data-inventory items an activity uses
--   processing_activity_third_parties  which vendors take part, and in what role
--   dpias                              DPIAs and TIAs; an approved one is frozen (versioned amend)
--   dpia_answers                       screening and section answers (wording snapshotted)
--   dpia_evidence / dpia_risks / dpia_findings   links to existing records
--   rights_requests                    the rights-request (DSR) queue; overdue is derived
--   rights_request_events              APPEND-ONLY timeline (deny_update)
--   rights_request_evidence            what was provided or deleted
--   rights_request_deadline_marks      one reminder per (request, due date, threshold)
--
-- plus two trigger functions (dpia_freeze_decided, dpia_answers_freeze: plain plpgsql, not
-- SECURITY DEFINER), three v_work_queue branches (the view is rebuilt with CREATE OR REPLACE;
-- security_invoker is kept and its first fourteen branches are unchanged), the six privacy
-- lookup lists for every existing organisation, default deadline policies for every existing
-- organisation, and the RBAC rows for the new `privacy` module on system roles.
--
-- It grants app_rw, enables AND forces row-level security and creates the tenant_isolation
-- policy on all thirteen tables itself, so it does not rely on 25 being re-run afterwards. FORCE
-- is safe because no SECURITY DEFINER function reads these tables; if one ever does (a public
-- request form, say), FORCE must come off that table first (see db/schema.sql's current_tenant()
-- note). It alters no existing table and adds no column to evidence, people or findings.
--
-- Run it on a 1.4.0 database FIRST in the 1.5.0 order (34, then 35), before the 1.5.0 API
-- starts. RUN IT AS THE SCHEMA OWNER (or a superuser): the role and lookup backfills must see
-- every organisation, so it refuses to run as app_rw.
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/34-privacy-ropa-dpia-dsr.sql
--
-- Safe to run more than once: every statement is guarded. main.py refuses to start against a
-- database that lacks these tables.
--
-- Mirrors the "1.5.0 #34" section and the v_work_queue view of db/schema.sql. If you change one,
-- change the other. The permission backfill mirrors SYSTEM_ROLES in api/core/permissions.py; the
-- lookup seeds mirror api/domain/vocabularies.py KINDS. The statute labels and default deadlines
-- are a starting vocabulary, not legal advice, and every organisation can edit them.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 34-privacy-ropa-dpia-dsr.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

-- One row per (organisation, regime). The API creates missing rows lazily with the defaults
-- (GDPR 30 days + up to 60 extension, DPDP 90 days, no extension, reminder 7 days before).
-- Changing a policy never rewrites the due date of a request already logged.
CREATE TABLE IF NOT EXISTS privacy_deadline_policies (
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    regime               text NOT NULL CHECK (regime IN ('GDPR', 'DPDP')),
    due_days             integer NOT NULL CHECK (due_days BETWEEN 1 AND 365),
    max_extension_days   integer NOT NULL DEFAULT 0 CHECK (max_extension_days BETWEEN 0 AND 365),
    reminder_days_before integer NOT NULL DEFAULT 7 CHECK (reminder_days_before BETWEEN 0 AND 60),
    updated_by_user_id   text REFERENCES users(id) ON DELETE SET NULL,
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (tenant_id, regime)
);

-- The record of processing activities. regime has no default on purpose: no organisation is
-- steered to one law. The lookup-backed columns are free text (an off-list value is kept).
CREATE TABLE IF NOT EXISTS processing_activities (
    id                       text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    reference                text NOT NULL,
    name                     text NOT NULL CHECK (length(btrim(name)) > 0),
    purpose                  text NOT NULL,
    description              text,
    regime                   text NOT NULL CHECK (regime IN ('GDPR', 'DPDP', 'BOTH')),
    our_role                 text NOT NULL DEFAULT 'CONTROLLER'
                             CHECK (our_role IN ('CONTROLLER', 'PROCESSOR', 'JOINT_CONTROLLER')),
    legal_basis              text,
    data_subject_categories  text[] NOT NULL DEFAULT '{}',
    personal_data_categories text[] NOT NULL DEFAULT '{}',
    special_category_data    boolean NOT NULL DEFAULT false,
    children_data            boolean NOT NULL DEFAULT false,
    sources                  text,
    recipients_note          text,
    cross_border_transfer    boolean NOT NULL DEFAULT false,
    transfer_countries       text[] NOT NULL DEFAULT '{}',
    transfer_mechanism       text,
    retention_period         text,
    security_measures        text,
    owner_person_id          text,
    status                   text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'ACTIVE', 'RETIRED')),
    dpia_required            text NOT NULL DEFAULT 'UNKNOWN' CHECK (dpia_required IN ('UNKNOWN', 'YES', 'NO')),
    last_reviewed_at         iso_ts,
    next_review_at           iso_ts,
    created_by_user_id       text REFERENCES users(id) ON DELETE SET NULL,
    created_at               iso_ts NOT NULL DEFAULT now_iso(),
    updated_at               iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, reference),
    CONSTRAINT pa_transfer_has_countries CHECK (NOT cross_border_transfer OR cardinality(transfer_countries) > 0),
    CONSTRAINT pa_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS processing_activity_data_items (
    tenant_id              text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    processing_activity_id text NOT NULL,
    data_item_id           text NOT NULL,
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (processing_activity_id, data_item_id),
    CONSTRAINT padi_pa_fk FOREIGN KEY (processing_activity_id, tenant_id)
        REFERENCES processing_activities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT padi_item_fk FOREIGN KEY (data_item_id, tenant_id)
        REFERENCES data_items (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS processing_activity_third_parties (
    tenant_id              text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    processing_activity_id text NOT NULL,
    third_party_id         text NOT NULL,
    role                   text NOT NULL DEFAULT 'PROCESSOR'
                           CHECK (role IN ('PROCESSOR', 'SUB_PROCESSOR', 'JOINT_CONTROLLER', 'RECIPIENT')),
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (processing_activity_id, third_party_id),
    CONSTRAINT patp_pa_fk FOREIGN KEY (processing_activity_id, tenant_id)
        REFERENCES processing_activities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT patp_tp_fk FOREIGN KEY (third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE
);

-- A DPIA (or TIA). Amending an APPROVED one creates version n+1 with the same reference and
-- supersedes_id; approving the amendment marks the old one SUPERSEDED. A decided row is frozen
-- by dpia_freeze_decided(). dpia_pa_fk is SET NULL (column-list form) so a decided DPIA survives
-- the deletion of its processing activity; the API fills project_description at create time, so
-- dpia_subject still holds after that SET NULL.
CREATE TABLE IF NOT EXISTS dpias (
    id                          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    reference                   text NOT NULL,
    version                     integer NOT NULL DEFAULT 1 CHECK (version >= 1),
    kind                        text NOT NULL DEFAULT 'DPIA' CHECK (kind IN ('DPIA', 'TIA')),
    title                       text NOT NULL CHECK (length(btrim(title)) > 0),
    processing_activity_id      text,
    project_description         text,
    regime                      text NOT NULL CHECK (regime IN ('GDPR', 'DPDP', 'BOTH')),
    status                      text NOT NULL DEFAULT 'DRAFT'
                                CHECK (status IN ('DRAFT', 'IN_REVIEW', 'APPROVED', 'REJECTED', 'SUPERSEDED')),
    screening_result            text NOT NULL DEFAULT 'UNDETERMINED'
                                CHECK (screening_result IN ('REQUIRED', 'NOT_REQUIRED', 'UNDETERMINED')),
    risk_description            text,
    inherent_risk               text CHECK (inherent_risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    measures                    text,
    residual_risk               text CHECK (residual_risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    dpo_consulted               boolean NOT NULL DEFAULT false,
    dpo_advice                  text,
    prior_consultation_required boolean NOT NULL DEFAULT false,
    owner_person_id             text,
    reviewer_person_id          text,
    supersedes_id               text,
    amendment_reason            text,
    submitted_at                iso_ts,
    submitted_by_user_id        text REFERENCES users(id) ON DELETE SET NULL,
    decided_at                  iso_ts,
    decided_by_user_id          text REFERENCES users(id) ON DELETE SET NULL,
    decision_note               text,
    signed_off_by_person_id     text,
    content_sha256              text,
    next_review_at              iso_ts,
    created_by_user_id          text REFERENCES users(id) ON DELETE SET NULL,
    created_at                  iso_ts NOT NULL DEFAULT now_iso(),
    updated_at                  iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, reference, version),
    CONSTRAINT dpia_subject CHECK (processing_activity_id IS NOT NULL OR length(btrim(coalesce(project_description, ''))) > 0),
    CONSTRAINT dpia_decided_shape CHECK (status NOT IN ('APPROVED', 'REJECTED')
        OR (decided_at IS NOT NULL AND content_sha256 IS NOT NULL)),
    CONSTRAINT dpia_approved_signed CHECK (status <> 'APPROVED' OR signed_off_by_person_id IS NOT NULL),
    CONSTRAINT dpia_amend_has_reason CHECK (supersedes_id IS NULL OR amendment_reason IS NOT NULL),
    CONSTRAINT dpia_not_own_parent CHECK (supersedes_id IS DISTINCT FROM id),
    CONSTRAINT dpia_pa_fk FOREIGN KEY (processing_activity_id, tenant_id)
        REFERENCES processing_activities (id, tenant_id) ON DELETE SET NULL (processing_activity_id),
    CONSTRAINT dpia_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT dpia_reviewer_fk FOREIGN KEY (reviewer_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT dpia_signer_fk FOREIGN KEY (signed_off_by_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT dpia_supersedes_fk FOREIGN KEY (supersedes_id, tenant_id)
        REFERENCES dpias (id, tenant_id) ON DELETE RESTRICT
);

-- question_text is a snapshot of the catalogue wording (api/domain/privacy_catalog.py), so a
-- signed-off DPIA keeps the questions it was signed against. Writable only while the DPIA is a
-- DRAFT (dpia_answers_freeze).
CREATE TABLE IF NOT EXISTS dpia_answers (
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    dpia_id            text NOT NULL,
    question_key       text NOT NULL CHECK (question_key ~ '^[a-z0-9_]+(\.[a-z0-9_]+)+$'),
    section            text NOT NULL,
    question_text      text NOT NULL,
    answer_choice      text CHECK (answer_choice IN ('YES', 'NO', 'NA', 'UNSURE')),
    answer_text        text,
    updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (dpia_id, question_key),
    CONSTRAINT dpa_dpia_fk FOREIGN KEY (dpia_id, tenant_id)
        REFERENCES dpias (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dpia_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    dpia_id     text NOT NULL,
    evidence_id text NOT NULL,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (dpia_id, evidence_id),
    CONSTRAINT dpe_dpia_fk FOREIGN KEY (dpia_id, tenant_id)
        REFERENCES dpias (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT dpe_ev_fk FOREIGN KEY (evidence_id, tenant_id)
        REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dpia_risks (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    dpia_id    text NOT NULL,
    risk_id    text NOT NULL,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (dpia_id, risk_id),
    CONSTRAINT dpr_dpia_fk FOREIGN KEY (dpia_id, tenant_id)
        REFERENCES dpias (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT dpr_risk_fk FOREIGN KEY (risk_id, tenant_id)
        REFERENCES risks (id, tenant_id) ON DELETE CASCADE
);

-- The link that makes a finding's derived source "privacy" (api/routers/findings.py).
CREATE TABLE IF NOT EXISTS dpia_findings (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    dpia_id    text NOT NULL,
    finding_id text NOT NULL,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (dpia_id, finding_id),
    CONSTRAINT dpf_dpia_fk FOREIGN KEY (dpia_id, tenant_id)
        REFERENCES dpias (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT dpf_finding_fk FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE
);

-- Requester PII lives here and in this table only: activity_log rows and webhook payloads carry
-- the id and reference, never the name, email, phone or identity notes. due_at is computed from
-- the policy when the request is logged; overdue is derived (coalesce(extended_due_at, due_at)).
CREATE TABLE IF NOT EXISTS rights_requests (
    id                         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    reference                  text NOT NULL,
    regime                     text NOT NULL CHECK (regime IN ('GDPR', 'DPDP', 'BOTH')),
    request_type               text NOT NULL,
    channel                    text,
    requester_name             text NOT NULL CHECK (length(btrim(requester_name)) > 0),
    requester_email            email_addr,
    requester_phone            text,
    requester_reference        text,
    on_behalf_of               text,
    identity_verified_at       iso_ts,
    identity_verification_note text,
    processing_activity_id     text,
    received_at                iso_ts NOT NULL,
    due_at                     iso_ts NOT NULL,
    extended_due_at            iso_ts,
    extension_reason           text,
    assignee_person_id         text,
    status                     text NOT NULL DEFAULT 'OPEN'
                               CHECK (status IN ('OPEN', 'IN_PROGRESS', 'EXTENDED', 'COMPLETED', 'REJECTED')),
    outcome                    text CHECK (outcome IN ('FULFILLED', 'PARTIALLY_FULFILLED', 'REFUSED', 'WITHDRAWN')),
    outcome_notes              text,
    rejection_reason           text,
    completed_at               iso_ts,
    closed_by_user_id          text REFERENCES users(id) ON DELETE SET NULL,
    created_by_user_id         text REFERENCES users(id) ON DELETE SET NULL,
    created_at                 iso_ts NOT NULL DEFAULT now_iso(),
    updated_at                 iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, reference),
    CONSTRAINT rr_due_after_received CHECK (due_at >= received_at),
    CONSTRAINT rr_extended_shape CHECK (status <> 'EXTENDED'
        OR (extended_due_at IS NOT NULL AND extended_due_at > due_at AND extension_reason IS NOT NULL)),
    CONSTRAINT rr_completed_shape CHECK (status <> 'COMPLETED' OR (completed_at IS NOT NULL AND outcome IS NOT NULL)),
    CONSTRAINT rr_rejected_shape CHECK (status <> 'REJECTED' OR (completed_at IS NOT NULL AND rejection_reason IS NOT NULL)),
    CONSTRAINT rr_pa_fk FOREIGN KEY (processing_activity_id, tenant_id)
        REFERENCES processing_activities (id, tenant_id) ON DELETE SET NULL (processing_activity_id),
    CONSTRAINT rr_assignee_fk FOREIGN KEY (assignee_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- Append-only (deny_update below); DELETE stays allowed so a request's deletion cascades.
CREATE TABLE IF NOT EXISTS rights_request_events (
    id            text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    request_id    text NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('CREATED', 'NOTE', 'STATUS', 'ASSIGNED', 'EXTENDED', 'VERIFIED')),
    body          text,
    from_status   text,
    to_status     text,
    actor_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at    iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT rre_request_fk FOREIGN KEY (request_id, tenant_id)
        REFERENCES rights_requests (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS rights_request_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    request_id  text NOT NULL,
    evidence_id text NOT NULL,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (request_id, evidence_id),
    CONSTRAINT rrev_req_fk FOREIGN KEY (request_id, tenant_id)
        REFERENCES rights_requests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT rrev_ev_fk FOREIGN KEY (evidence_id, tenant_id)
        REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);

-- api/jobs/privacy_deadlines.py: one reminder per (request, effective due date, threshold).
-- threshold_days is the actual day count: the policy's reminder_days_before, 1, 0, or -1 for
-- overdue. An extension moves the effective due date, which starts a fresh set of reminders.
CREATE TABLE IF NOT EXISTS rights_request_deadline_marks (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    request_id     text NOT NULL,
    due_on         iso_ts NOT NULL,
    threshold_days smallint NOT NULL CHECK (threshold_days BETWEEN -1 AND 60),
    notified_at    iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (request_id, due_on, threshold_days),
    CONSTRAINT rrdm_req_fk FOREIGN KEY (request_id, tenant_id)
        REFERENCES rights_requests (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE INDEX IF NOT EXISTS ix_pa_tenant_status ON processing_activities (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_pa_review ON processing_activities (tenant_id, next_review_at)
    WHERE status = 'ACTIVE' AND next_review_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_padi_item ON processing_activity_data_items (data_item_id);
CREATE INDEX IF NOT EXISTS ix_patp_tp ON processing_activity_third_parties (third_party_id);
CREATE INDEX IF NOT EXISTS ix_dpias_status ON dpias (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_dpias_pa ON dpias (processing_activity_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_dpias_successor ON dpias (supersedes_id) WHERE supersedes_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_dpe_ev ON dpia_evidence (evidence_id);
CREATE INDEX IF NOT EXISTS ix_dpr_risk ON dpia_risks (risk_id);
CREATE INDEX IF NOT EXISTS ix_dpf_finding ON dpia_findings (finding_id);
CREATE INDEX IF NOT EXISTS ix_rr_open_due ON rights_requests (tenant_id, coalesce(extended_due_at, due_at))
    WHERE status IN ('OPEN', 'IN_PROGRESS', 'EXTENDED');
CREATE INDEX IF NOT EXISTS ix_rr_assignee ON rights_requests (tenant_id, assignee_person_id);
CREATE INDEX IF NOT EXISTS ix_rre_request ON rights_request_events (request_id, created_at);
CREATE INDEX IF NOT EXISTS ix_rrev_ev ON rights_request_evidence (evidence_id);

-- ── functions and triggers ──────────────────────────────────────────────────────────────
-- A decided DPIA (APPROVED, REJECTED, SUPERSEDED) is frozen. The only changes allowed are
-- APPROVED -> SUPERSEDED (its amendment was approved), next_review_at, processing_activity_id
-- -> NULL (the FK's SET NULL when the activity is deleted), updated_at (set_updated_at), and a
-- *_by_user_id going NULL (those FKs are ON DELETE SET NULL, so removing a login must not fail).

CREATE OR REPLACE FUNCTION dpia_freeze_decided() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    o jsonb := to_jsonb(OLD) - ARRAY['status', 'next_review_at', 'processing_activity_id', 'updated_at'];
    n jsonb := to_jsonb(NEW) - ARRAY['status', 'next_review_at', 'processing_activity_id', 'updated_at'];
    k text;
BEGIN
    IF OLD.status NOT IN ('APPROVED', 'REJECTED', 'SUPERSEDED') THEN
        RETURN NEW;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status
       AND NOT (OLD.status = 'APPROVED' AND NEW.status = 'SUPERSEDED') THEN
        RAISE EXCEPTION 'DPIA % v% is % and frozen: amend it instead', OLD.reference, OLD.version, OLD.status;
    END IF;
    IF NEW.processing_activity_id IS NOT NULL
       AND NEW.processing_activity_id IS DISTINCT FROM OLD.processing_activity_id THEN
        RAISE EXCEPTION 'DPIA % v% is % and frozen: amend it instead', OLD.reference, OLD.version, OLD.status;
    END IF;
    FOREACH k IN ARRAY ARRAY['created_by_user_id', 'submitted_by_user_id', 'decided_by_user_id'] LOOP
        IF n ->> k IS NULL THEN
            o := o - k;
            n := n - k;
        END IF;
    END LOOP;
    IF o IS DISTINCT FROM n THEN
        RAISE EXCEPTION 'DPIA % v% is % and frozen: amend it instead', OLD.reference, OLD.version, OLD.status;
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION dpia_answers_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE st text;
BEGIN
    SELECT d.status INTO st FROM dpias d WHERE d.id = NEW.dpia_id AND d.tenant_id = NEW.tenant_id;
    IF st IS NOT NULL AND st <> 'DRAFT' THEN
        RAISE EXCEPTION 'DPIA answers can change only while the DPIA is a draft (it is %)', st;
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_processing_activities_updated ON processing_activities;
CREATE TRIGGER trg_processing_activities_updated BEFORE UPDATE ON processing_activities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
DROP TRIGGER IF EXISTS trg_dpias_updated ON dpias;
CREATE TRIGGER trg_dpias_updated BEFORE UPDATE ON dpias
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
DROP TRIGGER IF EXISTS trg_dpias_freeze ON dpias;
CREATE TRIGGER trg_dpias_freeze BEFORE UPDATE ON dpias
    FOR EACH ROW EXECUTE FUNCTION dpia_freeze_decided();
DROP TRIGGER IF EXISTS trg_dpia_answers_freeze ON dpia_answers;
CREATE TRIGGER trg_dpia_answers_freeze BEFORE INSERT OR UPDATE ON dpia_answers
    FOR EACH ROW EXECUTE FUNCTION dpia_answers_freeze();
DROP TRIGGER IF EXISTS trg_rights_requests_updated ON rights_requests;
CREATE TRIGGER trg_rights_requests_updated BEFORE UPDATE ON rights_requests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: events cascade from their request (the M6 rule, see deny_update()).
DROP TRIGGER IF EXISTS trg_rre_immutable ON rights_request_events;
CREATE TRIGGER trg_rre_immutable BEFORE UPDATE ON rights_request_events
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- ── grants and row-level security (ENABLE + FORCE: no SECURITY DEFINER reads these) ────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON privacy_deadline_policies, processing_activities,
              processing_activity_data_items, processing_activity_third_parties, dpias,
              dpia_answers, dpia_evidence, dpia_risks, dpia_findings, rights_requests,
              rights_request_events, rights_request_evidence, rights_request_deadline_marks
              TO app_rw;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['privacy_deadline_policies', 'processing_activities',
                             'processing_activity_data_items', 'processing_activity_third_parties',
                             'dpias', 'dpia_answers', 'dpia_evidence', 'dpia_risks', 'dpia_findings',
                             'rights_requests', 'rights_request_events', 'rights_request_evidence',
                             'rights_request_deadline_marks']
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

-- ── v_work_queue: three privacy branches ────────────────────────────────────────────────
-- #34 owns this view in 1.5.0; no other 1.5.0 migration may redefine it (a later CREATE OR
-- REPLACE would silently drop these branches). The first fourteen branches are db/schema.sql's,
-- unchanged, with the same seven columns in the same order (a CREATE OR REPLACE requirement).

CREATE OR REPLACE VIEW v_work_queue WITH (security_invoker = true) AS
SELECT tenant_id, kind, entity_type, entity_id, title, due_on, owner_person_id FROM (
  SELECT tr.tenant_id, 'task_due' AS kind, 'task_run' AS entity_type, tr.id AS entity_id,
         t.title, tr.due_at AS due_on, t.assignee_person_id AS owner_person_id
    FROM task_runs tr JOIN tasks t ON t.id = tr.task_id WHERE tr.status IN ('pending', 'overdue')
  UNION ALL
  SELECT e.tenant_id, 'evidence_expiring', 'evidence', e.id, e.title, e.valid_until, NULL
    FROM evidence e WHERE e.state = 'FULFILLED' AND e.valid_until IS NOT NULL
  UNION ALL
  SELECT e.tenant_id, 'evidence_requested', 'evidence', e.id, e.title, e.due_at, NULL
    FROM evidence e WHERE e.state = 'REQUESTED'
  UNION ALL
  SELECT p.tenant_id, 'policy_review', 'policy', p.id, p.title, p.next_review_at, NULL
    FROM policies p WHERE p.status = 'active' AND p.next_review_at IS NOT NULL
  UNION ALL
  SELECT d.tenant_id, 'document_review', 'document', d.id, d.title, d.next_review_at, d.owner_person_id
    FROM documents d WHERE d.status = 'ACTIVE' AND d.next_review_at IS NOT NULL
  UNION ALL
  SELECT s.tenant_id, 'attestation_due', 'document_signature', s.id,
         dv.version_label, s.due_at, s.person_id
    FROM document_signatures s JOIN document_versions dv ON dv.id = s.document_version_id
   WHERE s.state = 'REQUESTED'
  UNION ALL
  SELECT dad.tenant_id, 'approval_due', 'document_approval_decision', dad.id,
         dv.version_label, dad.created_at, dad.approver_person_id
    FROM document_approval_decisions dad
    JOIN document_approvals da ON da.id = dad.approval_id
    JOIN document_versions dv  ON dv.id = da.document_version_id
   WHERE dad.state = 'PENDING' AND da.status = 'PENDING'
  UNION ALL
  SELECT o.tenant_id, 'obligation_review', 'obligation', o.id, o.requirement, o.next_review_date, o.owner_person_id
    FROM obligations o WHERE o.next_review_date IS NOT NULL
  UNION ALL
  SELECT r.tenant_id, 'risk_review', 'risk', r.id, r.title, r.next_review_at, r.owner_person_id
    FROM risks r WHERE r.status = 'OPEN' AND r.next_review_at IS NOT NULL
  UNION ALL
  SELECT a.tenant_id, 'vendor_assessment_expiring', 'third_party_assessment', a.id,
         tp.name, a.expires_at, tp.security_owner_person_id
    FROM third_party_assessments a JOIN third_parties tp ON tp.id = a.third_party_id
   WHERE a.expires_at IS NOT NULL
  UNION ALL
  SELECT g.tenant_id, 'agreement_expiring', 'third_party_agreement', g.id,
         tp.name || ' ' || g.kind, g.valid_until, tp.business_owner_person_id
    FROM third_party_agreements g JOIN third_parties tp ON tp.id = g.third_party_id
   WHERE g.valid_until IS NOT NULL
  UNION ALL
  SELECT ta.tenant_id, 'training_due', 'training_assignment', ta.id, tr.title, ta.due_at, ta.person_id
    FROM training_assignments ta JOIN trainings tr ON tr.id = ta.training_id
   WHERE ta.status IN ('ASSIGNED', 'OVERDUE')
  UNION ALL
  SELECT f.tenant_id, 'finding_due', 'finding', f.id, f.title, f.due_at, f.owner_person_id
    FROM findings f WHERE f.status IN ('open', 'remediation') AND f.due_at IS NOT NULL
  UNION ALL
  SELECT rm.tenant_id, 'auditor_ask', 'review_message', rm.id, left(rm.body, 120),
         rm.created_at, NULL
    FROM review_messages rm WHERE rm.kind = 'ask' AND rm.resolved_at IS NULL
  -- [1.5.0 #34 v_work_queue branches]
  UNION ALL
  SELECT rr.tenant_id, 'rights_request_due', 'rights_request', rr.id,
         rr.reference || ' ' || rr.request_type, coalesce(rr.extended_due_at, rr.due_at),
         rr.assignee_person_id
    FROM rights_requests rr WHERE rr.status IN ('OPEN', 'IN_PROGRESS', 'EXTENDED')
  UNION ALL
  SELECT d.tenant_id, 'dpia_signoff', 'dpia', d.id, d.title, d.submitted_at, d.reviewer_person_id
    FROM dpias d WHERE d.status = 'IN_REVIEW'
  UNION ALL
  SELECT d.tenant_id, 'dpia_review', 'dpia', d.id, d.title, d.next_review_at, d.owner_person_id
    FROM dpias d WHERE d.status = 'APPROVED' AND d.next_review_at IS NOT NULL
) q;

-- ── default deadline policies for every existing organisation ───────────────────────────
-- The same defaults api/domain/privacy.py ensure_policies() creates lazily. An organisation that
-- already edited its policy keeps it.

INSERT INTO privacy_deadline_policies (tenant_id, regime, due_days, max_extension_days, reminder_days_before)
SELECT tn.id, p.regime, p.due_days, p.max_extension_days, 7
  FROM tenants tn
 CROSS JOIN (VALUES ('GDPR', 30, 60), ('DPDP', 90, 0)) AS p(regime, due_days, max_extension_days)
ON CONFLICT (tenant_id, regime) DO NOTHING;

-- ── vocabulary: the six privacy lookup lists for every existing organisation ────────────
-- ON CONFLICT on lookup_values' own UNIQUE (tenant_id, kind, value): a rerun adds nothing, and a
-- value an admin already added by hand is left as it is.

INSERT INTO lookup_values (tenant_id, kind, value, sort_order, is_active)
SELECT tn.id, v.kind, v.value, v.sort_order, 1
  FROM tenants tn
 CROSS JOIN (VALUES
    ('privacy_legal_basis', 'GDPR — Consent (Art. 6(1)(a))', 0),
    ('privacy_legal_basis', 'GDPR — Contract (Art. 6(1)(b))', 1),
    ('privacy_legal_basis', 'GDPR — Legal obligation (Art. 6(1)(c))', 2),
    ('privacy_legal_basis', 'GDPR — Vital interests (Art. 6(1)(d))', 3),
    ('privacy_legal_basis', 'GDPR — Public task (Art. 6(1)(e))', 4),
    ('privacy_legal_basis', 'GDPR — Legitimate interests (Art. 6(1)(f))', 5),
    ('privacy_legal_basis', 'DPDP — Consent (s.6)', 6),
    ('privacy_legal_basis', 'DPDP — Voluntarily provided (s.7(a))', 7),
    ('privacy_legal_basis', 'DPDP — State benefit or function (s.7(b)/(c))', 8),
    ('privacy_legal_basis', 'DPDP — Legal obligation / court order (s.7(d)/(e))', 9),
    ('privacy_legal_basis', 'DPDP — Medical emergency / epidemic / disaster (s.7(f)–(h))', 10),
    ('privacy_legal_basis', 'DPDP — Employment (s.7(i))', 11),
    ('rights_request_type', 'GDPR — Access (Art. 15)', 0),
    ('rights_request_type', 'GDPR — Rectification (Art. 16)', 1),
    ('rights_request_type', 'GDPR — Erasure (Art. 17)', 2),
    ('rights_request_type', 'GDPR — Restriction (Art. 18)', 3),
    ('rights_request_type', 'GDPR — Portability (Art. 20)', 4),
    ('rights_request_type', 'GDPR — Objection (Art. 21)', 5),
    ('rights_request_type', 'GDPR — Automated decision review (Art. 22)', 6),
    ('rights_request_type', 'DPDP — Access to information (s.11)', 7),
    ('rights_request_type', 'DPDP — Correction / completion / updating (s.12)', 8),
    ('rights_request_type', 'DPDP — Erasure (s.12)', 9),
    ('rights_request_type', 'DPDP — Grievance redressal (s.13)', 10),
    ('rights_request_type', 'DPDP — Nomination (s.14)', 11),
    ('rights_request_type', 'Consent withdrawal (GDPR Art. 7(3) / DPDP s.6(4))', 12),
    ('rights_request_channel', 'Email', 0),
    ('rights_request_channel', 'Web form', 1),
    ('rights_request_channel', 'Letter', 2),
    ('rights_request_channel', 'Phone', 3),
    ('rights_request_channel', 'In person', 4),
    ('rights_request_channel', 'Consent manager (DPDP)', 5),
    ('data_subject_category', 'Customers', 0),
    ('data_subject_category', 'Prospects', 1),
    ('data_subject_category', 'Employees', 2),
    ('data_subject_category', 'Job applicants', 3),
    ('data_subject_category', 'Contractors', 4),
    ('data_subject_category', 'Vendor contacts', 5),
    ('data_subject_category', 'Website visitors', 6),
    ('data_subject_category', 'Children', 7),
    ('personal_data_category', 'Identity', 0),
    ('personal_data_category', 'Contact', 1),
    ('personal_data_category', 'Financial', 2),
    ('personal_data_category', 'Government ID (Aadhaar/PAN/passport)', 3),
    ('personal_data_category', 'Health', 4),
    ('personal_data_category', 'Biometric', 5),
    ('personal_data_category', 'Location', 6),
    ('personal_data_category', 'Online identifiers', 7),
    ('personal_data_category', 'Employment', 8),
    ('personal_data_category', 'Children''s data', 9),
    ('transfer_mechanism', 'GDPR — Adequacy decision', 0),
    ('transfer_mechanism', 'GDPR — Standard contractual clauses', 1),
    ('transfer_mechanism', 'GDPR — Binding corporate rules', 2),
    ('transfer_mechanism', 'GDPR — Art. 49 derogation', 3),
    ('transfer_mechanism', 'DPDP — Permitted country (s.16)', 4),
    ('transfer_mechanism', 'Not applicable', 5)
 ) AS v(kind, value, sort_order)
ON CONFLICT (tenant_id, kind, value) DO NOTHING;

-- ── RBAC: the privacy module on every organisation's system roles ───────────────────────
-- Admin: everything, including approve (DPIA sign-off and the deadline policies). Editor: view,
-- add, edit (no delete, no approve: EDITOR_EXCLUDED). Viewer: view. The Super Admin needs no rows
-- (they hold every permission in code). Custom roles are left alone: an admin ticks the boxes.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'privacy', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Admin', 'approve'),
               ('Editor', 'view'), ('Editor', 'add'), ('Editor', 'edit'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
