-- =====================================================================================
-- audit_rail v2 — FINAL PostgreSQL schema  (KIAM INTL PVT LTD)
-- Target: PostgreSQL 16 (docker-compose, host port 5433). Extensions required: NONE.
-- Supersedes db/schema.sql (27 tables). 60 tables. Applied by scripts/init_db.py.
--
-- TYPE POLICY (deliberate, and the single most important departure from both drafts):
--   * ids           = TEXT, DEFAULT gen_random_uuid()::text  — NOT native uuid.
--   * timestamps    = ISO-8601 UTC TEXT (domain iso_ts)      — NOT timestamptz/date.
--   * booleans      = INTEGER 0/1 on ported columns; native boolean on new tables.
--   * JSON          = TEXT on ported columns; jsonb on new columns.
--   WHY: api/database.py does `metadata.reflect(bind=engine)` and the whole API is
--   SQLAlchemy Core over reflected types. The app generates ids as str(uuid.uuid4())
--   and timestamps as util.now_iso() strings, and api/util.py slices them (`iso_date[:10]`).
--   Native uuid/timestamptz would change reflected Python types under 35+ call sites and
--   hard-break util.evidence_status()/review_status() (a `date` object is not sliceable),
--   which the dashboard calls on every request. ISO-8601 UTC TEXT sorts and range-scans
--   lexicographically == chronologically, so every queue index below is exact. Views cast
--   ::date where interval maths is needed. Cost: 36-byte ids. At 2-10 users, irrelevant.
--   Bonus: hashing TEXT timestamps is deterministic; timestamptz->text depends on the
--   DateStyle/TimeZone GUCs and is NOT immutable — the hash chain gets simpler, not harder.
--
-- ENUM POLICY: TEXT + CHECK everywhere (as the ported schema already does). No native
--   ENUM types: they buy nothing here and every ALTER TYPE is friction for a 2-10 team.
--   CASING: ported tables keep their exact lowercase vocab (zero app churn); new tables
--   use the docs' UPPERCASE. Mixed casing is a known, accepted papercut — see MIGRATION.
--
-- TENANCY: every tenant-owned table carries tenant_id, and every FK to a tenant-owned
--   parent is COMPOSITE — (tenant_id, parent_id) -> parent(tenant_id, id). Cross-tenant
--   linkage is structurally impossible, not merely unwritten. Child tables whose inserts
--   don't supply tenant_id get it from their parent via the inherit_tenant() trigger, so
--   NOT NULL + composite FK cost the app ZERO code changes.
-- =====================================================================================

-- Precondition: content hashes are only stable on a UTF8 database.
DO $$ BEGIN
    IF (SELECT pg_encoding_to_char(encoding) FROM pg_database
         WHERE datname = current_database()) <> 'UTF8' THEN
        RAISE EXCEPTION 'audit_rail requires a UTF8 database (content hashes assume it)';
    END IF;
END $$;


-- =====================================================================================
-- DOMAINS, HELPERS, TRIGGER FUNCTIONS
-- =====================================================================================

-- Permissive on purpose: accepts 'YYYY-MM-DD' (util.add_months output) and
-- 'YYYY-MM-DDTHH:MM:SSZ' (util.now_iso output). Both ::date-cast cleanly.
CREATE DOMAIN iso_ts AS text
    CHECK (VALUE ~ '^\d{4}-\d{2}-\d{2}([T ][0-9:.\+\-Z]*)?$');

-- Case-insensitive email without the citext extension.
CREATE DOMAIN email_addr AS text
    CHECK (VALUE = lower(VALUE) AND VALUE LIKE '%_@_%');

CREATE FUNCTION now_iso() RETURNS iso_ts LANGUAGE sql STABLE AS $$
    SELECT to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')::iso_ts $$;

CREATE FUNCTION sha256_hex(t text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(t, 'UTF8')), 'hex') $$;

-- Fills tenant_id from the row's parent when the app didn't supply it.
-- TG_ARGV[0] = parent table, TG_ARGV[1] = fk column on NEW.
-- This is what lets `insert(t("responses")).values(id=..., assessment_id=...)` — which
-- supplies NO tenant_id (assessments.py:196) — keep working against a NOT NULL column.
CREATE FUNCTION inherit_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE fk text;
BEGIN
    IF NEW.tenant_id IS NULL THEN
        fk := to_jsonb(NEW) ->> TG_ARGV[1];
        IF fk IS NOT NULL THEN
            EXECUTE format('SELECT tenant_id FROM %I WHERE id = $1', TG_ARGV[0])
              INTO NEW.tenant_id USING fk;
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION set_updated_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN NEW.updated_at := now_iso(); RETURN NEW; END $$;

-- Immutability. Denies UPDATE only (see M6 in the review notes): a DELETE arriving via
-- ON DELETE CASCADE from a legitimately-deleted parent must not deadlock the cascade.
-- activity_log additionally denies DELETE — its parent FK is RESTRICT, so nothing cascades.
CREATE FUNCTION deny_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% rows are append-only', TG_TABLE_NAME; END $$;

CREATE FUNCTION deny_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append-only (no UPDATE/DELETE)', TG_TABLE_NAME; END $$;


-- =====================================================================================
-- L0 · IDENTITY, TENANCY, PEOPLE, FILES
-- =====================================================================================

-- The customer org (P4: what the UI calls an "Organisation"). Single DB, app-enforced
-- scoping + composite FKs + (optional) RLS.
-- gst_number is the anti-duplicate key: one GSTIN, one organisation, globally. It is
-- NULLABLE rather than NOT NULL because Postgres allows many NULLs under a UNIQUE index,
-- which keeps pre-P4 tenants and test fixtures valid; POST /auth/signup requires it.
CREATE TABLE tenants (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    name                text NOT NULL,
    slug                text NOT NULL UNIQUE,
    gst_number          text UNIQUE,
    super_admin_user_id text,                       -- FK added in CROSS-LAYER section
    logo_file_id        text,                       -- P6. FK added in CROSS-LAYER section
    status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at          iso_ts NOT NULL DEFAULT now_iso()
);

-- A LOGIN. Auditor guests are users with no people row.
-- P4 NOTE: every PERSON now gets one of these too (created in status='invited' with a NULL
-- password_hash; they set the password themselves via user_invites). people.user_id is the
-- bridge. Magic-link attestation still works without any login — signing.py derives
-- everything from the token — so staff who never sign in are unaffected.
-- email is GLOBALLY unique: one human = one login across every organisation, with several
-- tenant_members rows.
CREATE TABLE users (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    email              text NOT NULL UNIQUE,
    full_name          text NOT NULL,
    password_hash      text,
    auth_provider      text NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'sr_iam')),
    is_platform_admin  integer NOT NULL DEFAULT 0 CHECK (is_platform_admin IN (0, 1)),
    status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'invited', 'disabled')),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    last_login_at      iso_ts
);

-- P4. Password policy support: min 8 alphanumeric, expires after 30 days, and the previous
-- 3 hashes may not be reused.
--   level 0 = current password, 1 = previous, 2 = the one before that.
-- A change shifts everyone down and deletes level 3, so at most 3 rows exist per user.
-- Expiry is measured from the level-0 row's changed_at, which is why the timestamp lives
-- here rather than on users.
CREATE TABLE user_password_history (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    user_id     text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash text NOT NULL,
    level       smallint NOT NULL CHECK (level BETWEEN 0 AND 2),
    changed_at  iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (user_id, level)
);

-- P4. Single-use invite so a new user sets their OWN password (admins never type one).
-- Deliberately NOT folded into signing_tokens: that table's st_exactly_one_target CHECK and
-- race-free redemption are security-critical and covered by tests; widening them for an
-- unrelated purpose would put attestation at risk. Same discipline though — hash only.
CREATE TABLE user_invites (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id     text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  text NOT NULL UNIQUE,
    invited_by_user_id text REFERENCES users(id),
    issued_at   iso_ts NOT NULL DEFAULT now_iso(),
    expires_at  iso_ts NOT NULL,
    consumed_at iso_ts,
    revoked_at  iso_ts
);
CREATE INDEX ix_user_invites_user ON user_invites (user_id) WHERE consumed_at IS NULL;

-- KEPT AS A REAL TABLE, NOT folded into people and NOT replaced by a view.
-- Rationale (this reverses draft B's headline decision): api/database.py reflects with
-- MetaData.reflect(bind=engine), whose `views` argument defaults to False — a view named
-- tenant_members is NOT reflected, so t("tenant_members") raises KeyError at import and
-- all 8 read sites (api/auth.py:159, tasks.py:20, assessments.py:31, evidence.py:87,
-- policies.py:94, templates.py:102/182, tasks_engine.py:68) die. Separately,
-- scripts/init_db.py and tests/conftest.py used to do a POSITIONAL
-- `INSERT INTO tenant_members VALUES (:i,:t,:u,:r,:c)`, which made any new column a
-- landmine. P4-S1 converted every such call site to a NAMED insert, so columns may now be
-- appended safely — keep them at the END and keep the inserts named.
--
-- P4-S2: `role_id` is the real authorisation source. The legacy `role` text column is kept
-- so pre-P4 rows (and fixtures that don't set role_id) still resolve — see
-- api/permissions.py LEGACY_ROLE_MAP.
CREATE TABLE tenant_members (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    user_id     text NOT NULL REFERENCES users(id),
    role        text NOT NULL CHECK (role IN ('admin', 'manager', 'member')),
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    role_id     text,                             -- FK added in CROSS-LAYER section
    UNIQUE (tenant_id, user_id),
    UNIQUE (id, tenant_id),
    UNIQUE (user_id, tenant_id)   -- referenced by people.user_id's composite FK
);

-- P4-S3. Admin-editable dropdown vocabularies (risk category, vendor category, asset
-- subtype, data type, incident category). Deliberately a TABLE rather than CHECK
-- constraints: these lists change per customer and adding a value must not need a
-- migration. True state machines (status, severity, classification) stay as CHECKs.
-- `kind` is validated against api/vocabularies.KINDS, not here.
CREATE TABLE lookup_values (
    id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind       text NOT NULL,
    value      text NOT NULL,
    sort_order integer NOT NULL DEFAULT 0,
    is_active  integer NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (tenant_id, kind, value)
);
CREATE INDEX ix_lookup_kind ON lookup_values (tenant_id, kind, sort_order);

-- P4-S2. RBAC: a role is a named bundle of (module, action) permissions, per organisation.
-- System roles (is_system=1) are seeded for every org and cannot be deleted; admins may add
-- their own. Permissions are deliberately module x action only — no record-level ownership.
CREATE TABLE roles (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        text NOT NULL,
    description text,
    is_system   integer NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (tenant_id, name),
    UNIQUE (id, tenant_id)
);

-- The checkbox matrix, one row per ticked box. The vocabulary lives in api/permissions.py
-- (MODULES x ACTIONS); it is intentionally NOT a CHECK constraint here, so adding a module
-- does not require a migration.
CREATE TABLE role_permissions (
    role_id  text NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    module   text NOT NULL,
    action   text NOT NULL,
    PRIMARY KEY (role_id, module, action)
);

-- #27. Scoped API tokens for machine access. A token is a bearer credential that is NOT a
-- user session: revocable, optionally expiring, and limited to the module x action pairs in
-- api_token_permissions. Only a prefix (for lookup) and a keyed hash are stored; the raw value
-- is shown once at creation. Permissions are read from these rows on every request, never from
-- the token string. actor_user_id is the optional login whose name is recorded as the author
-- of anything the token writes.
CREATE TABLE api_tokens (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name               text NOT NULL,
    token_prefix       text NOT NULL UNIQUE,
    token_hash         text NOT NULL,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    actor_user_id      text REFERENCES users(id) ON DELETE SET NULL,
    expires_at         iso_ts,
    revoked_at         iso_ts,
    last_used_at       iso_ts,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);
CREATE INDEX ix_api_tokens_tenant ON api_tokens (tenant_id);

CREATE TABLE api_token_permissions (
    token_id text NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    module   text NOT NULL,
    action   text NOT NULL,
    PRIMARY KEY (token_id, module, action)
);

-- M8. A HUMAN — with or without a login. The accountable owner of everything in L1-L3.
-- Ownership points here (survives account deletion, works for CMS/field engineers who
-- will never log in — D-SIGN). Actorship keeps pointing at users/tenant_members.
CREATE TABLE people (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    user_id             text,                       -- optional bridge to a login
    full_name           text NOT NULL,
    email               email_addr NOT NULL,
    employee_number     text,
    department          text,
    position            text,
    manager_id          text,
    contract_start_date iso_ts,
    contract_end_date   iso_ts,                     -- drives auto-INACTIVE (v_people_effective_state)
    state               text NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'INACTIVE')),
    source              text NOT NULL DEFAULT 'MANUAL' CHECK (source IN ('MANUAL', 'IMPORT')),
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, email),
    CONSTRAINT people_no_self_manage CHECK (manager_id IS DISTINCT FROM id),
    FOREIGN KEY (manager_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE SET NULL (manager_id),
    -- a person's login must already be a member of the SAME tenant
    FOREIGN KEY (user_id, tenant_id) REFERENCES tenant_members (user_id, tenant_id) ON DELETE SET NULL (user_id)
);
CREATE UNIQUE INDEX uq_people_user ON people (tenant_id, user_id) WHERE user_id IS NOT NULL;

-- Shared blob vault. sha256 feeds the evidence pack and the e-signature chain.
--
-- `purpose` (P6-S5) exists for one reason, and it is a security one. This table is shared by
-- evidence uploads, policy files, asset photos, contracts, templates, published PDFs and org
-- logos — and most of those routes store `file.content_type`, the value the BROWSER claimed
-- (see evidence.py, registers.py, templates.py). So a route that authorises "any image in my
-- tenant" by looking at `mime_type` is a cross-module read: upload a confidential contract
-- declaring `Content-Type: image/png` with `evidence.add`, and anyone holding `documents.view`
-- can fetch it back through the document-image route without ever holding `evidence.view`.
--
-- Authorising on `purpose` instead means a route can only ever reach rows that its own
-- sniffing upload path created. Adding a value here is therefore a deliberate act: it widens
-- what some route can serve.
CREATE TABLE files (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    storage_key           text NOT NULL UNIQUE,
    original_name         text NOT NULL,
    mime_type             text,
    size_bytes            integer,
    sha256                text,
    -- AGENT_PACKAGE (#56): auditrail-agent installers, the only rows the public agent route serves.
    -- VENDOR_UPLOAD (#35): a vendor's questionnaire attachments, the only rows the public vendor
    -- questionnaire route touches.
    purpose               text NOT NULL DEFAULT 'GENERIC'
                          CHECK (purpose IN ('GENERIC', 'DOC_IMAGE', 'AGENT_PACKAGE', 'VENDOR_UPLOAD')), -- [1.5.0 #35 widens]
    uploaded_by_member_id text REFERENCES tenant_members(id),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);


-- =====================================================================================
-- L1 · PROGRAM SUBSTRATE (M10/M12/M14) — the registers banks actually demand
-- =====================================================================================

-- M12. Security awareness / role training definitions (KSL #13, AnnexC #59, VRA #22.1).
CREATE TABLE trainings (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    title           text NOT NULL,
    description     text,
    cadence_months  integer CHECK (cadence_months > 0),
    owner_person_id text,
    status          text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED')),
    created_at      iso_ts NOT NULL DEFAULT now_iso(),
    updated_at      iso_ts NOT NULL DEFAULT now_iso(),
    -- #31: the course itself is a link, an uploaded PDF, or both. No player in the app.
    content_url     text CONSTRAINT trainings_content_url_http CHECK (content_url ~* '^https?://'),
    content_file_id text,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT trainings_content_file_fk FOREIGN KEY (content_file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE SET NULL (content_file_id)
);

-- Who owes which training by when; completion is evidenced, not asserted.
CREATE TABLE training_assignments (
    id           text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    training_id  text NOT NULL,
    person_id    text NOT NULL,
    due_at       iso_ts,
    completed_at iso_ts,
    evidence_id  text,                              -- FK added in CROSS-LAYER section
    status       text NOT NULL DEFAULT 'ASSIGNED'
                     CHECK (status IN ('ASSIGNED', 'COMPLETED', 'OVERDUE', 'WAIVED')),
    created_at   iso_ts NOT NULL DEFAULT now_iso(),
    updated_at   iso_ts NOT NULL DEFAULT now_iso(),
    -- #31: the note half of "optional evidence", who did what, and why a waiver was granted.
    completion_note      text,
    completed_by_user_id text REFERENCES users(id),
    waive_note           text,
    assigned_by_user_id  text REFERENCES users(id),
    UNIQUE (id, tenant_id),
    UNIQUE (training_id, person_id, due_at),
    CONSTRAINT ta_done_needs_ts CHECK (status <> 'COMPLETED' OR completed_at IS NOT NULL),
    FOREIGN KEY (training_id, tenant_id) REFERENCES trainings (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (person_id, tenant_id)   REFERENCES people    (id, tenant_id) ON DELETE RESTRICT
);

-- M10. The risk register — the #1 bank ask. Inherent -> treatment -> residual.
-- 1-5 scales here vs findings' 1-3 (AnnexC): deliberate, see MIGRATION note 8.
CREATE TABLE risks (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    reference            text,
    title                text NOT NULL,
    description          text,
    category             text,
    owner_person_id      text,
    reported_by_person_id text,                    -- P4-S7: who raised it
    reviewed_by_person_id text,                    -- P4-S7: who last reviewed the scoring
    inherent_likelihood  smallint CHECK (inherent_likelihood BETWEEN 1 AND 5),
    inherent_impact      smallint CHECK (inherent_impact BETWEEN 1 AND 5),
    inherent_score       smallint GENERATED ALWAYS AS (inherent_likelihood * inherent_impact) STORED,
    residual_likelihood  smallint CHECK (residual_likelihood BETWEEN 1 AND 5),
    residual_impact      smallint CHECK (residual_impact BETWEEN 1 AND 5),
    residual_score       smallint GENERATED ALWAYS AS (residual_likelihood * residual_impact) STORED,
    treatment            text CHECK (treatment IN ('MITIGATED', 'ACCEPTED', 'AVOIDED', 'TRANSFERRED', 'PENDING')),
    note                 text,
    status               text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CLOSED')),
    next_review_at       iso_ts,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, reference),
    FOREIGN KEY (owner_person_id, tenant_id)       REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (reported_by_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (reviewed_by_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- What treats / is threatened by a risk. Polymorphic-by-columns, arity-checked.
CREATE TABLE risk_links (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    risk_id        text NOT NULL,
    target_kind    text NOT NULL CHECK (target_kind IN ('CONTROL', 'DOCUMENT', 'OBLIGATION',
                                                        'ASSET', 'THIRD_PARTY', 'INCIDENT')),
    control_id     text,
    document_id    text,
    obligation_id  text,
    asset_id       text,
    third_party_id text,
    incident_id    text,
    note           text,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT rl_exactly_one CHECK (num_nonnulls(control_id, document_id, obligation_id,
                                                  asset_id, third_party_id, incident_id) = 1),
    CONSTRAINT rl_kind_matches CHECK (
        (target_kind = 'CONTROL'     AND control_id     IS NOT NULL) OR
        (target_kind = 'DOCUMENT'    AND document_id    IS NOT NULL) OR
        (target_kind = 'OBLIGATION'  AND obligation_id  IS NOT NULL) OR
        (target_kind = 'ASSET'       AND asset_id       IS NOT NULL) OR
        (target_kind = 'THIRD_PARTY' AND third_party_id IS NOT NULL) OR
        (target_kind = 'INCIDENT'    AND incident_id    IS NOT NULL)),
    FOREIGN KEY (risk_id, tenant_id) REFERENCES risks (id, tenant_id) ON DELETE CASCADE
);

-- M10. Asset tracker (VRA/AnnexC ask). PHYSICAL|VIRTUAL, owned, classified.
CREATE TABLE assets (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name                 text NOT NULL,
    description          text,
    asset_type           text NOT NULL DEFAULT 'VIRTUAL' CHECK (asset_type IN ('PHYSICAL', 'VIRTUAL')),
    owner_person_id      text,
    quantity             integer NOT NULL DEFAULT 1 CHECK (quantity >= 0),
    data_types_stored    text[] NOT NULL DEFAULT '{}',
    criticality          text CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    location             text,
    -- P4-S7: type-aware detail. Real nullable columns, not a JSONB bag — this schema has
    -- no jsonb column anywhere, and the PHYSICAL/VIRTUAL field set is closed, so columns
    -- reach the API for free (list_assets does select(a)) and keep their type discipline.
    -- Deliberately NO cross-field CHECK: a PATCH flipping asset_type while the other
    -- side's columns are still populated would 500 on a CheckViolation. Shape is enforced
    -- in api/routers/registers.py's _validate_asset against the MERGED row, the same way
    -- findings deliberately has no "closed needs root_cause" CHECK (see its comment).
    subtype              text,                      -- lookup_values kind='asset_subtype'
    manufacturer         text,                      -- PHYSICAL
    model                text,                      -- PHYSICAL
    serial_number        text,                      -- PHYSICAL
    hostname             text,                      -- VIRTUAL
    ip_address           text,                      -- VIRTUAL; text not inet — a typo must
                                                    -- be a 400, not an opaque 22P02 500
    cloud_provider       text,                      -- VIRTUAL
    service_url          text,                      -- VIRTUAL
    vendor_third_party_id text,                     -- FK added in CROSS-LAYER section
    -- P4-S7: a photograph of the physical unit. Goes into `files`, not `evidence` — same
    -- reasoning as third_party_agreements.file_id: a rack photo is an attribute of the
    -- asset, not a dated compliance artifact with its own expiry to track.
    photo_file_id        text,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (photo_file_id, tenant_id)   REFERENCES files  (id, tenant_id) ON DELETE RESTRICT
);

-- M10. Data inventory (classification drives the SoA + document classification).
CREATE TABLE data_items (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name            text NOT NULL,
    description     text,
    data_type       text,                           -- P4-S7: lookup_values kind='data_type'
    owner_person_id text,
    classification  text NOT NULL DEFAULT 'INTERNAL'
                        CHECK (classification IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET')),
    retention_note  text,
    created_at      iso_ts NOT NULL DEFAULT now_iso(),
    updated_at      iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- M10. Vendors. parent_third_party_id = the 4th-party chain banks ask us to disclose.
CREATE TABLE third_parties (
    id                       text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name                     text NOT NULL,
    legal_name               text,
    parent_third_party_id    text,                  -- self-FK: our vendor's vendor
    category                 text,
    countries                text[] NOT NULL DEFAULT '{}',
    certifications           text[] NOT NULL DEFAULT '{}',
    business_owner_person_id text,
    security_owner_person_id text,
    criticality              text CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status                   text NOT NULL DEFAULT 'ACTIVE'
                                 CHECK (status IN ('ACTIVE', 'OFFBOARDING', 'TERMINATED')),
    created_at               iso_ts NOT NULL DEFAULT now_iso(),
    updated_at               iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT tp_no_self_parent CHECK (parent_third_party_id IS DISTINCT FROM id),
    FOREIGN KEY (parent_third_party_id, tenant_id)    REFERENCES third_parties (id, tenant_id) ON DELETE SET NULL (parent_third_party_id),
    FOREIGN KEY (business_owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (security_owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- DPA/BAA/NDA/SLA/MSA with expiry — an expiring-agreement queue banks ask for by name.
CREATE TABLE third_party_agreements (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    third_party_id text NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('DPA', 'BAA', 'NDA', 'SLA', 'MSA', 'OTHER')),
    reference      text,
    valid_from     iso_ts,
    valid_until    iso_ts,
    file_id        text,
    notes          text,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (third_party_id, tenant_id) REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (file_id, tenant_id)        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

-- Vendor security assessments — expires_at is the point (a 2023 review is not 2026 assurance).
CREATE TABLE third_party_assessments (
    id                text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id         text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    third_party_id    text NOT NULL,
    assessed_at       iso_ts,
    expires_at        iso_ts,
    data_sensitivity  text CHECK (data_sensitivity IN ('NONE', 'LOW', 'MEDIUM', 'HIGH')),
    business_impact   text CHECK (business_impact IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    outcome           text CHECK (outcome IN ('PASS', 'PASS_WITH_ACTIONS', 'FAIL')),
    notes             text,
    evidence_id       text,                         -- FK added in CROSS-LAYER section
    created_at        iso_ts NOT NULL DEFAULT now_iso(),
    updated_at        iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (third_party_id, tenant_id) REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE
);

-- M10. Legal/contractual obligations. regulator='RBI' is the driver here.
CREATE TABLE obligations (
    id               text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    area             text,
    source           text,
    requirement      text NOT NULL,
    regulator        text,
    type             text CHECK (type IN ('LEGAL', 'CONTRACTUAL')),
    owner_person_id  text,
    clause_id        text,                          -- FK added in CROSS-LAYER section
    last_review_date iso_ts,
    next_review_date iso_ts,
    status           text NOT NULL DEFAULT 'PARTIALLY_COMPLIANT'
                         CHECK (status IN ('COMPLIANT', 'PARTIALLY_COMPLIANT', 'NON_COMPLIANT')),
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    updated_at       iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- M10. Incident tracker WITH RCA — banks ask for the RCA, not the ticket.
CREATE TABLE incidents (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    reference       text,
    title           text NOT NULL,
    description     text,
    severity        text CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    -- P5-S4. Free text, NOT a CHECK: the allowed values live in `lookup_values` under the
    -- `incident_category` kind (api/vocabularies.py), so an admin can extend them from the
    -- Masters screen without a migration. Same shape as risks.category / assets.subtype.
    -- The vocabulary was seeded in P4-S3 and sat unused because the column never existed.
    category        text,
    detected_at     iso_ts,
    resolved_at     iso_ts,
    root_cause      text,
    -- P4-S7. Narrative only. TRACKED corrective actions (owner / due date / status) belong
    -- in `findings`, which is already the org-level CAPA register — a second CAPA engine
    -- here would be a design mistake. Deliberately NOT added to inc_closed_needs_rca:
    -- one close gate (root_cause) is enough, and a second would change what CLOSED means
    -- for every incident already in the table.
    resolution      text,
    corrective_action text,
    lessons_learnt  text,
    owner_person_id text,
    status          text NOT NULL DEFAULT 'OPEN'
                        CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED', 'CLOSED')),
    created_at      iso_ts NOT NULL DEFAULT now_iso(),
    updated_at      iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, reference),
    CONSTRAINT inc_closed_needs_rca CHECK (status <> 'CLOSED' OR root_cause IS NOT NULL),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- P4-S7. The incident timeline: what happened, when, and who said so.
--
-- APPEND-ONLY via deny_update(), NOT deny_change(): this table cascades from incidents, and
-- denying DELETE too would make an incident permanently undeletable with an opaque error —
-- the M6 mistake documented at the append-only trigger block below. Consequence, accepted
-- deliberately: a timeline entry can never be edited. The UI offers "add a correction",
-- not an edit pencil, because tamper-evidence is the point for a bank auditor.
--
-- occurred_at is the REAL-WORLD time and is backdatable ("containment at 02:15"); created_at
-- is when it was typed in. Both matter in an incident report.
--
-- The author is a USER, not a person: people.user_id is nullable, so a person FK would be
-- unfillable for the common case. Mirrors review_messages.author_user_id.
CREATE TABLE incident_events (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    incident_id    text NOT NULL,
    event_type     text NOT NULL CHECK (event_type IN ('DETECTED', 'CONTAINMENT', 'INVESTIGATION',
                       'CORRECTIVE_ACTION', 'COMMUNICATION', 'COMMENT', 'RESOLVED', 'CLOSED')),
    body           text NOT NULL,
    author_user_id text REFERENCES users(id),      -- NULL only for system-generated events
    author_kind    text NOT NULL DEFAULT 'member' CHECK (author_kind IN ('member', 'system')),
    occurred_at    iso_ts NOT NULL DEFAULT now_iso(),
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    -- Insertion order, and the ONLY reliable tiebreak this table has. Both now_iso()
    -- implementations (SQL and api/util.py) are second-resolution, so two entries logged
    -- in the same second tie on occurred_at AND created_at — leaving Postgres free to
    -- return the timeline in any order it likes. An append-only incident narrative that
    -- silently reorders itself is worse than no narrative at all, so reads sort by
    -- (occurred_at, seq): user-stated chronology first, then the order it was written.
    seq            bigserial NOT NULL,
    UNIQUE (id, tenant_id),
    CONSTRAINT ie_member_has_author CHECK (author_kind <> 'member' OR author_user_id IS NOT NULL),
    FOREIGN KEY (incident_id, tenant_id) REFERENCES incidents (id, tenant_id) ON DELETE CASCADE
);

-- M14. Privileged access review campaigns (explicit bank ask).
CREATE TABLE access_review_campaigns (
    id           text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name         text NOT NULL,
    description  text,
    status       text NOT NULL DEFAULT 'DRAFT'
                     CHECK (status IN ('DRAFT', 'IN_PROGRESS', 'PENDING_ACTIONS', 'COMPLETED', 'CANCELLED')),
    started_at   iso_ts,
    completed_at iso_ts,
    document_id  text,                              -- FK added in CROSS-LAYER section
    due_at       iso_ts,                            -- #32
    owner_person_id text,                           -- #32: who runs the campaign
    created_at   iso_ts NOT NULL DEFAULT now_iso(),
    updated_at   iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT arc_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (owner_person_id)
);

-- CSV-first: no connectors needed. The upload lands in the file vault (sha256 for free).
CREATE TABLE access_review_sources (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    campaign_id    text NOT NULL,
    name           text NOT NULL,
    source_file_id text,                            -- the uploaded CSV, not an inline blob
    connector_ref  text,
    imported_at    iso_ts,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (campaign_id, tenant_id)    REFERENCES access_review_campaigns (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (source_file_id, tenant_id) REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

-- One account row under review. person_id NULL = unmatched account (itself a finding).
CREATE TABLE access_review_entries (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    campaign_id    text NOT NULL,
    source_id      text NOT NULL,
    person_id      text,
    email          text,
    account_name   text,                            -- #32: for accounts without an email
    roles          text[] NOT NULL DEFAULT '{}',
    is_admin       boolean NOT NULL DEFAULT false,
    mfa_status     text CHECK (mfa_status IN ('ENABLED', 'DISABLED', 'UNKNOWN')),
    account_type   text NOT NULL DEFAULT 'USER' CHECK (account_type IN ('USER', 'SERVICE_ACCOUNT')),
    last_login     iso_ts,
    flag_count     integer NOT NULL DEFAULT 0,
    decision       text NOT NULL DEFAULT 'PENDING'
                       CHECK (decision IN ('PENDING', 'APPROVED', 'REVOKE', 'DEFER', 'ESCALATE')),
    decision_note  text,
    decided_by_person_id text,
    decided_at     iso_ts,
    -- #32: a REVOKE is only recorded here; it is removed in the source system by hand and
    -- then marked actioned with a note. No follow-up task is created (the project owner, 17 Dec 2026).
    revocation_actioned_at           iso_ts,
    revocation_actioned_by_person_id text,
    revocation_note                  text,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    updated_at     iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT are_decided_needs_who CHECK (decision = 'PENDING'
                                            OR (decided_by_person_id IS NOT NULL AND decided_at IS NOT NULL)),
    CONSTRAINT are_actioned_needs_revoke CHECK (revocation_actioned_at IS NULL
                                            OR (decision = 'REVOKE' AND revocation_actioned_by_person_id IS NOT NULL)),
    FOREIGN KEY (campaign_id, tenant_id)          REFERENCES access_review_campaigns (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (source_id, tenant_id)            REFERENCES access_review_sources   (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (person_id, tenant_id)            REFERENCES people (id, tenant_id) ON DELETE SET NULL (person_id),
    FOREIGN KEY (decided_by_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT are_actioned_by_fk FOREIGN KEY (revocation_actioned_by_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- The 15 flags, one row each + its reason. Replaces the docs' parallel flags[]/flag_reasons[]:
-- "element i matches element i" is not expressible as a constraint and drifts silently.
CREATE TABLE access_review_entry_flags (
    tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    entry_id  text NOT NULL,
    code      text NOT NULL,                        -- e.g. NO_MFA, DORMANT_90D, ORPHANED, ADMIN_NO_MFA
    reason    text,
    PRIMARY KEY (entry_id, code),
    FOREIGN KEY (entry_id, tenant_id) REFERENCES access_review_entries (id, tenant_id) ON DELETE CASCADE
);

-- Append-only decision history: who decided what, when, and why. Never rewritten.
CREATE TABLE access_review_decisions (
    id               text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    entry_id         text NOT NULL,
    decision         text NOT NULL CHECK (decision IN ('APPROVED', 'REVOKE', 'DEFER', 'ESCALATE')),
    note             text,
    decided_by_person_id text,
    decided_at       iso_ts NOT NULL DEFAULT now_iso(),
    -- #32: insertion order. decided_at is second-resolution, so two decisions on one entry in
    -- the same second tie; history reads sort by (decided_at, seq), as incident_events does.
    seq              bigserial NOT NULL,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (entry_id, tenant_id)             REFERENCES access_review_entries (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (decided_by_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);


-- =====================================================================================
-- L2 · CONTROLS (ported: "our measures") & FRAMEWORK CLAUSES (new) & SoA
-- =====================================================================================

-- PORTED. Control taxonomy (AM, NI, ...). One nesting level in practice.
CREATE TABLE domains (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    parent_id   text,
    code        text,
    name        text NOT NULL,
    description text,
    sort_order  integer NOT NULL DEFAULT 0,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (parent_id, tenant_id) REFERENCES domains (id, tenant_id)
);

-- PORTED, name kept per D-TERMS. OUR 95 reusable implementations (industry: "measures").
-- framework_refs (JSON tags) is RETAINED as-is and additionally normalised into
-- control_clause_map at migration — zero API refs, so the column is free to keep as a
-- provenance record rather than deleted (draft A dropped it; that loses the import audit trail).
CREATE TABLE controls (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id),
    domain_id            text NOT NULL,
    code                 text NOT NULL,
    statement            text NOT NULL,
    guidance             text,
    lifecycle            text NOT NULL CHECK (lifecycle IN ('one_time', 'recurring', 'per_audit')),
    recurrence_months    integer,
    applicability        text NOT NULL DEFAULT 'applicable'
                             CHECK (applicability IN ('applicable', 'not_applicable')),
    na_justification     text,
    reactivation_trigger text,
    stock_response       text CHECK (stock_response IN ('yes', 'partial', 'no', 'na')),
    stock_comment        text,
    owner_member_id      text REFERENCES tenant_members(id),
    owner_person_id      text,                      -- NEW: accountable human (D-SIGN); member kept for the app
    framework_refs       text,                      -- legacy JSON tags, superseded by control_clause_map
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (tenant_id, code),
    UNIQUE (id, tenant_id),
    CONSTRAINT controls_na_needs_reason CHECK (applicability <> 'not_applicable'
                                               OR na_justification IS NOT NULL),
    CONSTRAINT controls_recurring_needs_months CHECK (lifecycle <> 'recurring'
                                                      OR recurrence_months IS NOT NULL),
    FOREIGN KEY (domain_id, tenant_id)       REFERENCES domains (id, tenant_id),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people  (id, tenant_id) ON DELETE RESTRICT
);

-- PORTED + EXTENDED. "This control must be evidenced by X, every N months."
-- cadence_months/is_mandatory are NEW and load-bearing: they are what make v_evidence_gaps
-- able to call undated evidence STALE (see the M1 fix).
CREATE TABLE control_evidence_requirements (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    control_id     text NOT NULL,
    evidence_type  text NOT NULL,                   -- Phase 0 Doc 2 §3 vocabulary
    cadence_months integer CHECK (cadence_months > 0),   -- NEW: how often it must be refreshed
    is_mandatory   boolean NOT NULL DEFAULT true,        -- NEW
    note           text,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (control_id, tenant_id) REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

-- M13. ISO 27001 / SOC 2 / hand-authored RBI. Tenant-owned copies (see MIGRATION note 7).
CREATE TABLE frameworks (
    id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    code       text NOT NULL,                       -- ISO27001-2022 | SOC2 | RBI-ITO
    name       text NOT NULL,
    version    text,
    source     text NOT NULL DEFAULT 'IMPORTED' CHECK (source IN ('AUTHORED', 'IMPORTED')),
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    updated_at iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, code)
);

-- An EXTERNAL requirement: A.5.16, CC6.1, an RBI clause. (Industry calls this a "Control".)
CREATE TABLE framework_clauses (
    id           text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    framework_id text NOT NULL,
    ref          text NOT NULL,
    title        text NOT NULL,
    description  text,
    sort_order   integer NOT NULL DEFAULT 0,
    UNIQUE (id, tenant_id),
    UNIQUE (framework_id, ref),
    FOREIGN KEY (framework_id, tenant_id) REFERENCES frameworks (id, tenant_id) ON DELETE CASCADE
);

-- D-FRAMEWORK: MANY-TO-MANY. One control satisfies A.5.16 AND CC6.1 AND an RBI clause.
-- This is the explicit fix for Probo's single-framework Control.
CREATE TABLE control_clause_map (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    control_id text NOT NULL,
    clause_id  text NOT NULL,
    note       text,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (control_id, clause_id),
    FOREIGN KEY (control_id, tenant_id) REFERENCES controls          (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (clause_id, tenant_id)  REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE
);

-- M10b. Which controls satisfy which legal/contractual obligation (RBI etc.). M2M, so one
-- control can answer several obligations and one obligation lean on several controls. Feeds
-- the SoA's reason-for-inclusion in Sprint 7.
CREATE TABLE control_obligation_map (
    tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    control_id    text NOT NULL,
    obligation_id text NOT NULL,
    note          text,
    created_at    iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (control_id, obligation_id),
    FOREIGN KEY (control_id, tenant_id)    REFERENCES controls    (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (obligation_id, tenant_id) REFERENCES obligations (id, tenant_id) ON DELETE CASCADE
);

-- M13. The SoA header; document_id is the published, approved, signed rendering.
CREATE TABLE statements_of_applicability (
    id           text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name         text NOT NULL,
    framework_id text NOT NULL,
    document_id  text,                              -- FK added in CROSS-LAYER section
    -- #29: when "Export SoA" last stored a snapshot into document_id, and who did it.
    last_exported_at         iso_ts,
    last_exported_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at   iso_ts NOT NULL DEFAULT now_iso(),
    updated_at   iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (framework_id, tenant_id) REFERENCES frameworks (id, tenant_id) ON DELETE RESTRICT
);
-- #29: one SoA per framework (decision 3: every framework gets its own).
CREATE UNIQUE INDEX uq_soa_framework ON statements_of_applicability (tenant_id, framework_id);

-- Per-clause applicable/justification. reason-for-inclusion is DERIVED, not stored
-- (v_soa_reason_for_inclusion) — it falls out of the risk/obligation graph.
CREATE TABLE applicability_statements (
    id            text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    soa_id        text NOT NULL,
    clause_id     text NOT NULL,
    applicable    boolean NOT NULL DEFAULT true,
    justification text,
    -- #29. NULL = not set yet; the API then suggests one from readiness (covered/stale/uncovered).
    implementation_status text CHECK (implementation_status IN
                              ('NOT_STARTED', 'PLANNED', 'PARTIAL', 'IMPLEMENTED')),
    updated_at         iso_ts,
    updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE (id, tenant_id),
    UNIQUE (soa_id, clause_id),
    CONSTRAINT as_na_needs_reason CHECK (applicable OR justification IS NOT NULL),
    FOREIGN KEY (soa_id, tenant_id)    REFERENCES statements_of_applicability (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (clause_id, tenant_id) REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE
);


-- #29: which framework clauses a policy TEMPLATE (documents.document_type = 'TEMPLATE') is
-- written for. Drives the template library's framework filter and the readiness report's
-- "suggested policy template". FKs are added in the CROSS-LAYER section (documents comes later).
CREATE TABLE policy_template_clauses (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_id text NOT NULL,
    clause_id   text NOT NULL,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (document_id, clause_id),
    FOREIGN KEY (clause_id, tenant_id) REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX idx_ptc_clause ON policy_template_clauses (tenant_id, clause_id);


-- =====================================================================================
-- L3 · DOCUMENTS (M9/M11) — AUTHORED policies + GENERATED registers
-- =====================================================================================

-- D-GENERATED. write_mode AUTHORED = a human writes markdown; GENERATED = a register
-- renders itself. generator_key is CHECK-constrained: an unconstrained key silently
-- falls through the drift CASE and never flags (the M2 fix).
CREATE TABLE documents (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    title                 text NOT NULL,
    description           text,
    document_type         text NOT NULL DEFAULT 'POLICY'
                              -- [1.6.0 #87 widens]
                              CHECK (document_type IN ('GOVERNANCE', 'POLICY', 'PROCEDURE', 'PLAN',
                                                       'REGISTER', 'RECORD', 'REPORT', 'TEMPLATE', 'SOA',
                                                       'DIAGRAM')),
    -- P7-S5: was CHECKed to ('PUBLIC','INTERNAL','CONFIDENTIAL','SECRET'), same as
    -- data_items.classification below still is. Deliberately widened to a free-text,
    -- admin-editable vocabulary (lookup_values kind='document_classification',
    -- api/domain/vocabularies.py) so an org can add e.g. RESTRICTED without a migration —
    -- Admin/Masters had no way to manage this field at all. data_items.classification is
    -- untouched: only the request that named Document Classification changes.
    classification        text NOT NULL DEFAULT 'INTERNAL',
    write_mode            text NOT NULL DEFAULT 'AUTHORED' CHECK (write_mode IN ('AUTHORED', 'GENERATED')),
    generator_key         text CHECK (generator_key IN ('risk_list', 'asset_list', 'data_list',
                                                        'third_party_list', 'obligation_list',
                                                        'incident_list', 'finding_list',
                                                        'training_records', 'access_review', 'soa')),
    owner_person_id       text NOT NULL,            -- Probo lacks this. Every doc has a human.
    review_cadence_months integer CHECK (review_cadence_months > 0),
    next_review_at        iso_ts,
    current_published_version_id text,              -- FK added in CROSS-LAYER section
    status                text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    trust_visibility      text NOT NULL DEFAULT 'NONE'
                              CHECK (trust_visibility IN ('NONE', 'PRIVATE', 'PUBLIC')),
    legacy_policy_id      text,                     -- provenance from the folded policies table
    -- #29: the built-in catalogue key on a TEMPLATE copied from api/domain/policy_templates.py
    -- (makes "Load starter templates" idempotent), and the template a document was started
    -- from (FK added in CROSS-LAYER section; SET NULL, so deleting a template never touches it).
    template_source_key   text,
    created_from_document_id text,
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    updated_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT doc_generated_needs_key CHECK ((write_mode = 'GENERATED') = (generator_key IS NOT NULL)),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- major.minor, markdown content, frozen at publish. The published row IS the snapshot —
-- no snapshots table (Probo built one and dropped it).
-- source_row_count/source_max_updated_at are captured at publish for GENERATED docs: together
-- they detect DELETIONS from a register, which a max(updated_at) probe cannot (the M2 fix).
CREATE TABLE document_versions (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_id           text NOT NULL,
    major                 integer NOT NULL CHECK (major >= 0),
    minor                 integer NOT NULL CHECK (minor >= 0),
    version_label         text GENERATED ALWAYS AS (major::text || '.' || minor::text) STORED,
    content               text NOT NULL DEFAULT '',
    -- P4-S4: authored content is HTML now (TipTap). Everything written before that sprint is
    -- markdown and STAYS markdown — sanitising or converting it would change content_sha256,
    -- which electronic_signatures.file_sha256 pins, orphaning every attestation. The format is
    -- an explicit column rather than sniffed: `Use the <b>badge</b>` is valid markdown that any
    -- heuristic reads as HTML, and the meaning of already-signed bytes must not be a guess.
    content_format        text NOT NULL DEFAULT 'MARKDOWN'
                              -- P5-S2: SHEET holds a JSON grid (see api/render.py
                              -- sheet_json_to_html), not markup — never sanitised as HTML,
                              -- same as MARKDOWN is deliberately left raw.
                              -- [1.6.0 #87 widens]
                              CHECK (content_format IN ('MARKDOWN', 'HTML', 'SHEET', 'DIAGRAM')),
    content_sha256        text GENERATED ALWAYS AS (sha256_hex(content)) STORED,
    changelog             text,
    status                text NOT NULL DEFAULT 'DRAFT'
                              CHECK (status IN ('DRAFT', 'PENDING_APPROVAL', 'PUBLISHED', 'SUPERSEDED')),
    published_at          iso_ts,
    file_id               text,                     -- rendered PDF (WeasyPrint)
    source_row_count      integer,                  -- GENERATED docs: register size at publish
    source_max_updated_at iso_ts,                   -- GENERATED docs: register high-water mark
    created_by_member_id  text REFERENCES tenant_members(id),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    updated_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (document_id, major, minor),
    CONSTRAINT dv_published_needs_ts CHECK (status <> 'PUBLISHED' OR published_at IS NOT NULL),
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (file_id, tenant_id)     REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

-- D-APPROVAL. threshold_required = M of N. Probo's "quorum" is unanimity; that's the bug.
CREATE TABLE document_approvals (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_version_id text NOT NULL,
    threshold_required  integer NOT NULL CHECK (threshold_required >= 1),
    status              text NOT NULL DEFAULT 'PENDING'
                            CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
    opened_at           iso_ts NOT NULL DEFAULT now_iso(),
    closed_at           iso_ts,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (document_version_id, tenant_id) REFERENCES document_versions (id, tenant_id) ON DELETE CASCADE
);

-- One approver's verdict, optionally e-signed.
CREATE TABLE document_approval_decisions (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    approval_id         text NOT NULL,
    approver_person_id  text NOT NULL,
    state               text NOT NULL DEFAULT 'PENDING'
                            CHECK (state IN ('PENDING', 'APPROVED', 'REJECTED', 'ABSTAINED')),
    comment             text,
    e_signature_id      text,                       -- FK added in CROSS-LAYER section
    decided_at          iso_ts,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (approval_id, approver_person_id),
    CONSTRAINT dad_decided_needs_ts CHECK (state = 'PENDING' OR decided_at IS NOT NULL),
    FOREIGN KEY (approval_id, tenant_id)        REFERENCES document_approvals (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (approver_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- D-AUDIENCE. Probo cannot express "everyone". rule+value; EXPLICIT uses person_id.
CREATE TABLE document_audiences (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_id text NOT NULL,
    rule        text NOT NULL CHECK (rule IN ('ALL_EMPLOYEES', 'DEPARTMENT', 'EXPLICIT')),
    value       text,                               -- department name when rule=DEPARTMENT
    person_id   text,                               -- the person when rule=EXPLICIT
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT da_rule_shape CHECK (
        (rule = 'ALL_EMPLOYEES' AND value IS NULL     AND person_id IS NULL) OR
        (rule = 'DEPARTMENT'    AND value IS NOT NULL AND person_id IS NULL) OR
        (rule = 'EXPLICIT'      AND value IS NULL     AND person_id IS NOT NULL)),
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (person_id, tenant_id)   REFERENCES people    (id, tenant_id) ON DELETE CASCADE
);

-- D-SIGN evidence chain. Immutable once written. NOT tied to a login: signer_person_id
-- may be a person with user_id IS NULL, and signer_label carries an external signer's email.
CREATE TABLE electronic_signatures (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    signer_person_id    text,                       -- NULL for a purely external signer (bank NDA)
    signer_label        text,                       -- email/name as presented, frozen
    signer_name         text NOT NULL,
    consent_text        text NOT NULL,              -- the exact wording shown, frozen
    signer_ip           inet,
    signer_user_agent   text,
    file_sha256         text,                       -- what was signed (document_versions.content_sha256)
    certificate_file_id text,                       -- signing certificate PDF (TSA deferred)
    signed_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT esig_has_identity CHECK (signer_person_id IS NOT NULL OR signer_label IS NOT NULL),
    FOREIGN KEY (signer_person_id, tenant_id)    REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (certificate_file_id, tenant_id) REFERENCES files  (id, tenant_id) ON DELETE RESTRICT
);

-- The attestation request + result. due_at is NEW: without it an attestation can never be
-- overdue, only older, and D-AUDIENCE's queue has nothing to sort on.
CREATE TABLE document_signatures (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_version_id text NOT NULL,
    person_id           text NOT NULL,
    state               text NOT NULL DEFAULT 'REQUESTED'
                            CHECK (state IN ('REQUESTED', 'SIGNED', 'EXEMPT')),
    requested_at        iso_ts NOT NULL DEFAULT now_iso(),
    due_at              iso_ts,
    signed_at           iso_ts,
    e_signature_id      text,
    exempt_reason       text,
    UNIQUE (id, tenant_id),
    UNIQUE (document_version_id, person_id),
    CONSTRAINT ds_signed_needs_esig CHECK (state <> 'SIGNED'
                                           OR (e_signature_id IS NOT NULL AND signed_at IS NOT NULL)),
    CONSTRAINT ds_exempt_needs_reason CHECK (state <> 'EXEMPT' OR exempt_reason IS NOT NULL),
    FOREIGN KEY (document_version_id, tenant_id) REFERENCES document_versions (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (person_id, tenant_id)           REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (e_signature_id, tenant_id)      REFERENCES electronic_signatures (id, tenant_id) ON DELETE RESTRICT
);

-- D-SIGN: the MAGIC LINK. We store sha256(token) only — the raw 256-bit value exists
-- solely inside the emailed URL. Redemption is one race-free statement:
--   UPDATE signing_tokens SET consumed_at = now_iso()
--    WHERE token_hash = sha256_hex($1) AND consumed_at IS NULL AND revoked_at IS NULL
--      AND expires_at > now_iso() RETURNING *;
-- Exactly one target must be bound (the M5 fix) — a token bound to nothing is a live
-- credential for an undefined action.
CREATE TABLE signing_tokens (
    id                            text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                     text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    token_hash                    text NOT NULL UNIQUE,
    purpose                       text NOT NULL CHECK (purpose IN ('ATTEST', 'APPROVE', 'NDA')),
    document_signature_id         text,
    document_approval_decision_id text,
    trust_access_id               text,
    sent_to_email                 text NOT NULL,
    consent_text                  text NOT NULL,    -- frozen at issue, not at redemption
    issued_at                     iso_ts NOT NULL DEFAULT now_iso(),
    expires_at                    iso_ts NOT NULL,
    consumed_at                   iso_ts,
    revoked_at                    iso_ts,
    UNIQUE (id, tenant_id),
    CONSTRAINT st_exactly_one_target CHECK (num_nonnulls(document_signature_id,
                                                         document_approval_decision_id,
                                                         trust_access_id) = 1),
    CONSTRAINT st_purpose_matches CHECK (
        (purpose = 'ATTEST'  AND document_signature_id IS NOT NULL) OR
        (purpose = 'APPROVE' AND document_approval_decision_id IS NOT NULL) OR
        (purpose = 'NDA'     AND trust_access_id IS NOT NULL))
);

-- ---- control <-> document (P4-S5) ------------------------------------------------------
-- "This control is written down in that policy." Many-to-many: one policy documents dozens
-- of controls, and one control is documented by a policy AND a procedure AND a plan.
-- Mirrors control_obligation_map — the regulation side of the same fact — rather than
-- extending risk_links' polymorphic shape: a control's link targets are a closed set and
-- both sides here are plain M2M. Declared after `documents` so BOTH composite FKs are
-- inline and nothing has to defer to the CROSS-LAYER section.
CREATE TABLE control_documents (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    control_id  text NOT NULL,
    document_id text NOT NULL,
    note        text,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (control_id, document_id),
    FOREIGN KEY (control_id, tenant_id)  REFERENCES controls  (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE CASCADE
);

-- TRANSITIONAL (drop at end of M9). api/routers/policies.py + dashboard.py:73 still read
-- these. They are superseded by documents/document_versions but kept so the cutover to
-- Postgres and the fold to documents are SEPARATE, revertible steps. See MIGRATION.
CREATE TABLE policies (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    title                 text NOT NULL,
    description           text,
    owner_member_id       text REFERENCES tenant_members(id),
    review_cadence_months integer,
    next_review_at        iso_ts,
    status                text NOT NULL DEFAULT 'active' CHECK (status IN ('draft', 'active', 'retired')),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);

CREATE TABLE policy_versions (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    policy_id             text NOT NULL,
    version_label         text NOT NULL,
    file_id               text REFERENCES files(id),
    approved_by_member_id text REFERENCES tenant_members(id),
    approved_at           iso_ts,
    effective_from        iso_ts,
    notes                 text,
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (policy_id, tenant_id) REFERENCES policies (id, tenant_id)
);


-- =====================================================================================
-- L4 · EVIDENCE — typed, dated, EXPIRING, REQUESTED->FULFILLED  (***D-MOAT***)
-- =====================================================================================

-- PORTED + EXTENDED.
-- NAMING (the trap both drafts spotted and doc 3 §4 sets): `evidence_type` ALREADY holds the
-- Phase 0 §3 catalogue (policy_doc|certificate|report|log|screenshot) and is what the gap
-- list matches requirements on. Doc 3's "add evidence_type FILE|LINK" must NOT overwrite it —
-- that is a different fact (how it is stored). The new column is `medium`.
-- `state` DEFAULTS TO 'FULFILLED' — deliberately (the C6 fix): every existing row IS
-- fulfilled evidence, and any other default silently empties every D-MOAT queue.
CREATE TABLE evidence (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    title                 text NOT NULL,
    evidence_type         text NOT NULL,            -- WHAT it is (Phase 0 catalogue)
    medium                text NOT NULL DEFAULT 'FILE' CHECK (medium IN ('FILE', 'LINK')),  -- HOW it is stored
    state                 text NOT NULL DEFAULT 'FULFILLED' CHECK (state IN ('REQUESTED', 'FULFILLED')),
    file_id               text,
    external_url          text,
    policy_version_id     text,                     -- legacy; zero API refs. -> document_version_id at M9
    document_version_id   text,                     -- NEW: when the artifact IS a document
    requirement_id        text,                     -- NEW: which control requirement this satisfies
    requested_by_control_id text,
    requested_by_member_id  text REFERENCES tenant_members(id),
    -- issue #13: which task completion produced this artifact, if any — lets the vault
    -- list hide task-completion uploads by default instead of mixing them in with
    -- deliberately-curated evidence. NULL for everything uploaded any other way.
    -- FK added in CROSS-LAYER section: task_runs is declared later in this file.
    source_task_run_id   text,
    due_at                iso_ts,                   -- for state=REQUESTED
    issued_at             iso_ts,
    valid_until           iso_ts,                   -- ***freshness: a 2023 VAPT is not 2026 evidence***
    notes                 text,
    created_by_member_id  text REFERENCES tenant_members(id),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    -- A FULFILLED artifact must actually exist. "FULFILLED but empty" is unrepresentable.
    CONSTRAINT ev_fulfilled_has_body CHECK (state <> 'FULFILLED'
        OR file_id IS NOT NULL OR external_url IS NOT NULL OR document_version_id IS NOT NULL),
    CONSTRAINT ev_medium_matches CHECK (
        (medium = 'LINK' AND external_url IS NOT NULL) OR
        (medium = 'FILE' AND (state = 'REQUESTED' OR file_id IS NOT NULL OR document_version_id IS NOT NULL))),
    FOREIGN KEY (file_id, tenant_id)                 REFERENCES files (id, tenant_id),
    FOREIGN KEY (policy_version_id, tenant_id)       REFERENCES policy_versions (id, tenant_id),
    FOREIGN KEY (document_version_id, tenant_id)     REFERENCES document_versions (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (requirement_id, tenant_id)          REFERENCES control_evidence_requirements (id, tenant_id) ON DELETE SET NULL (requirement_id),
    FOREIGN KEY (requested_by_control_id, tenant_id) REFERENCES controls (id, tenant_id) ON DELETE SET NULL (requested_by_control_id)
);

-- M2M: one ISO cert backs dozens of controls.
CREATE TABLE evidence_controls (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    evidence_id text NOT NULL,
    control_id  text NOT NULL,
    PRIMARY KEY (evidence_id, control_id),
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (control_id, tenant_id)  REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

-- P4-S7 · register <-> evidence joins. Modelled on evidence_controls above rather than
-- adding a 7th kind to risk_links: that table is polymorphic-one-column-per-kind, and a new
-- kind means editing FIVE artifacts (the target_kind CHECK, rl_exactly_one, rl_kind_matches,
-- a CROSS-LAYER FK, and uq_risk_link_target's coalesce list — miss that last one and
-- concurrent double-clicks silently land duplicate rows). A join table's PK on the pair
-- dedupes for free. The semantics differ too: a risk_links row is navigation and carries a
-- note; evidence is an attachment whose natural key IS the pair.
CREATE TABLE risk_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    risk_id     text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY (risk_id, evidence_id),
    FOREIGN KEY (risk_id, tenant_id)     REFERENCES risks    (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE incident_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    incident_id text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY (incident_id, evidence_id),
    FOREIGN KEY (incident_id, tenant_id) REFERENCES incidents (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence  (id, tenant_id) ON DELETE CASCADE
);


-- =====================================================================================
-- L5 · TIME — the recurrence engine (***D-MOAT***, APScheduler)
-- =====================================================================================

CREATE TABLE tasks (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id),
    control_id         text,
    policy_id          text,                        -- legacy source; document_id supersedes at M9
    document_id        text,                        -- NEW
    risk_id            text,                        -- P4-S9: a follow-up task raised on a risk
    assessment_id      text,                        -- P4-S9: a task raised out of an audit
    title              text NOT NULL,
    description        text,
    cadence_months     integer,                     -- legacy: months-only, written by generate_tasks()
                                                     -- for recurring controls. NULL = one-off.
    -- P4-S9: general recurrence for hand-created tasks. DAILY/WEEKLY are day arithmetic;
    -- MONTHLY/QUARTERLY/YEARLY are add_months() with a baked-in multiplier — QUARTERLY is
    -- mechanically MONTHLY x3, kept as its own value because that is the word a compliance
    -- calendar actually uses. No ONE_OFF value: NULL frequency (like NULL cadence_months
    -- above) already means "does not recur" — a magic enum member would just duplicate that.
    frequency          text CHECK (frequency IN ('DAILY', 'WEEKLY', 'MONTHLY', 'QUARTERLY', 'YEARLY')),
    interval_count     integer CHECK (interval_count IS NULL OR interval_count > 0),
    assignee_member_id text REFERENCES tenant_members(id),
    assignee_person_id text,                        -- NEW: staff without logins can own tasks
    next_due_at        iso_ts,
    status             text NOT NULL DEFAULT 'active'
                           CHECK (status IN ('active', 'paused', 'completed')),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    -- frequency and interval_count travel together — both or neither.
    CONSTRAINT tasks_recurrence_shape CHECK (
        (frequency IS NULL AND interval_count IS NULL) OR
        (frequency IS NOT NULL AND interval_count IS NOT NULL)),
    -- Two recurrence systems on one row would leave "which is authoritative?" to guesswork.
    -- generate_tasks() only ever writes cadence_months; the API only ever writes frequency.
    CONSTRAINT tasks_recurrence_not_both CHECK (NOT (frequency IS NOT NULL AND cadence_months IS NOT NULL)),
    FOREIGN KEY (control_id, tenant_id)         REFERENCES controls (id, tenant_id),
    FOREIGN KEY (policy_id, tenant_id)          REFERENCES policies (id, tenant_id),
    -- SET NULL, not RESTRICT: DELETE /risks/{id} hard-deletes (registers.py), so a RESTRICT
    -- here would be the dormant-FK trap P4-S7/S8 both hit — the first task ever linked to a
    -- risk would turn that risk's delete into a 500. A task can outlive the risk that raised
    -- it; same reasoning as tasks_document_fk below and obligations_clause_fk.
    FOREIGN KEY (risk_id, tenant_id)            REFERENCES risks (id, tenant_id) ON DELETE SET NULL (risk_id),
    FOREIGN KEY (assignee_person_id, tenant_id) REFERENCES people   (id, tenant_id) ON DELETE RESTRICT
);

-- One occurrence of a recurring task.
-- NOTE: deliberately NOT UNIQUE (task_id, due_at). complete_run() anchors the next due
-- date to this run's own due_at, and a backfilled run (#20 S4) is dated from the task's
-- anniversary, so nothing guarantees one run per due_at. A unique constraint would turn
-- either path into a 500. Add one only together with an engine-side guard.
CREATE TABLE task_runs (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id),
    task_id                text NOT NULL,
    due_at                 iso_ts NOT NULL,
    status                 text NOT NULL DEFAULT 'pending'
                               CHECK (status IN ('pending', 'done', 'overdue', 'skipped')),
    completed_at           iso_ts,
    completed_by_member_id text REFERENCES tenant_members(id),
    evidence_id            text,
    notes                  text,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (task_id, tenant_id)     REFERENCES tasks (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id)
);

-- #20 S4. Evidence gathered for a past period (a backfill), linked to the run for that
-- period. Kept apart from task_runs.evidence_id so a backfill never touches a run's completion
-- data, and so one period can hold several files. Applied to live databases by hand from
-- db/migrations/20-task-run-evidence.sql.
CREATE TABLE task_run_evidence (
    task_run_id text NOT NULL,
    evidence_id text NOT NULL,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (task_run_id, evidence_id),
    FOREIGN KEY (task_run_id, tenant_id) REFERENCES task_runs (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX idx_task_run_evidence_tenant ON task_run_evidence (tenant_id);

-- #30 — outbound webhooks. Mirrors db/migrations/30-outbound-webhooks.sql; change both together.
-- signing_secret is stored raw: HMAC needs the key itself. It is never returned after create.
CREATE TABLE webhook_endpoints (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id),
    url                    text NOT NULL,
    description            text,
    signing_secret         text NOT NULL,
    event_types            text[] NOT NULL DEFAULT '{}',
    status                 text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    disabled_reason        text,
    consecutive_failures   integer NOT NULL DEFAULT 0,
    created_by_member_id   text REFERENCES tenant_members(id),
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    updated_at             iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);
CREATE INDEX idx_webhook_endpoints_tenant ON webhook_endpoints (tenant_id);

CREATE TABLE webhook_deliveries (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id),
    endpoint_id        text NOT NULL,
    event_type         text NOT NULL,
    payload            text NOT NULL,                 -- the exact bytes that are signed and sent
    status             text NOT NULL DEFAULT 'PENDING'
                       CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    attempts           integer NOT NULL DEFAULT 0,
    next_attempt_at    iso_ts NOT NULL,
    last_error         text,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    delivered_at       iso_ts,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (endpoint_id, tenant_id) REFERENCES webhook_endpoints (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries (status, next_attempt_at);
CREATE INDEX idx_webhook_deliveries_endpoint ON webhook_deliveries (endpoint_id, created_at);

CREATE TABLE webhook_delivery_attempts (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id),
    delivery_id        text NOT NULL,
    attempt            integer NOT NULL,
    response_status    integer,
    error              text,
    attempted_at       iso_ts NOT NULL DEFAULT now_iso(),
    FOREIGN KEY (delivery_id, tenant_id) REFERENCES webhook_deliveries (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX idx_webhook_delivery_attempts_delivery ON webhook_delivery_attempts (delivery_id);

-- evidence.expired fires once per expiry date: this marks that it has fired for valid_until.
CREATE TABLE webhook_expiry_marks (
    tenant_id          text NOT NULL REFERENCES tenants(id),
    evidence_id        text NOT NULL,
    valid_until        iso_ts NOT NULL,
    fired_at           iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (evidence_id, valid_until),
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);


-- =====================================================================================
-- L6 · AUDIT RESPONSE — templates, assessments, the crosswalk, findings (ours; the moat)
-- =====================================================================================

CREATE TABLE templates (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id),
    bank_name      text NOT NULL,
    title          text NOT NULL,
    version_label  text,
    source_file_id text,
    status         text NOT NULL DEFAULT 'importing'
                       CHECK (status IN ('importing', 'active', 'archived')),
    notes          text,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (source_file_id, tenant_id) REFERENCES files (id, tenant_id)
);

CREATE TABLE template_sections (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    template_id text NOT NULL,
    parent_id   text,
    title       text NOT NULL,
    sort_order  integer NOT NULL DEFAULT 0,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (template_id, tenant_id) REFERENCES templates (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (parent_id, tenant_id)   REFERENCES template_sections (id, tenant_id)
);

-- The bank's point. `number` is kept verbatim — duplicates exist (KSL #89), so it is NOT unique.
CREATE TABLE questions (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id),
    template_id        text NOT NULL,
    section_id         text,
    number             text,
    text               text NOT NULL,
    rationale          text,
    testing_procedure  text,
    evidence_mandatory integer NOT NULL DEFAULT 0 CHECK (evidence_mandatory IN (0, 1)),
    classification     text,
    response_scale     text,                        -- JSON, e.g. ["yes","no","na"]
    sort_order         integer NOT NULL DEFAULT 0,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (template_id, tenant_id) REFERENCES templates (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (section_id, tenant_id)  REFERENCES template_sections (id, tenant_id)
);

-- ***THE CROSSWALK*** — bank question -> our control. Probo has no equivalent.
CREATE TABLE question_control_map (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id),
    question_id            text NOT NULL,
    control_id             text NOT NULL,
    confidence             real,
    status                 text NOT NULL DEFAULT 'suggested'
                               CHECK (status IN ('suggested', 'confirmed', 'rejected')),
    confirmed_by_member_id text REFERENCES tenant_members(id),
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (question_id, control_id),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (question_id, tenant_id) REFERENCES questions (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (control_id, tenant_id)  REFERENCES controls  (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE scoring_configs (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    template_id text NOT NULL UNIQUE,
    config      text NOT NULL,                      -- JSON: scale, LxI matrix, verdict bands (D7)
    updated_at  iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (template_id, tenant_id) REFERENCES templates (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE assessments (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    template_id           text NOT NULL,
    title                 text NOT NULL,
    bank_name             text,
    period_start          iso_ts,
    period_end            iso_ts,
    status                text NOT NULL DEFAULT 'draft'
                              CHECK (status IN ('draft', 'in_progress', 'submitted',
                                                'in_review', 'verdict_issued', 'closed')),
    predicted_verdict     text,
    verdict               text,
    verdict_notes         text,
    vendor_spoc_member_id text REFERENCES tenant_members(id),
    bank_spoc_name        text,
    bank_spoc_email       text,
    created_by_member_id  text REFERENCES tenant_members(id),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    closed_at             iso_ts,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (template_id, tenant_id) REFERENCES templates (id, tenant_id)
);

-- D2. Auditors (PwC/Deloitte) are per-assessment guests, expiring and revocable.
-- The old unconditional UNIQUE (assessment_id, user_id) is REPLACED by a partial unique
-- index below, so a revoked auditor can be re-invited (assessments.py:537 relies on the
-- "existing or new" path). Guests are users with NO people row: they are not in our org chart.
CREATE TABLE assessment_guests (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id),
    assessment_id        text NOT NULL,
    user_id              text NOT NULL REFERENCES users(id),
    role                 text NOT NULL DEFAULT 'auditor' CHECK (role IN ('auditor', 'observer')),
    firm                 text,                          -- "PwC" — which firm audited us
    invited_by_member_id text REFERENCES tenant_members(id),
    invited_at           iso_ts NOT NULL DEFAULT now_iso(),
    expires_at           iso_ts,
    revoked_at           iso_ts,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (assessment_id, tenant_id) REFERENCES assessments (id, tenant_id) ON DELETE CASCADE
);

-- #28 — questionnaire answer library: approved answers that can be applied to any audit
-- question. Separate from a control's stock_response (which stays as it is): this keys on the
-- question's wording and carries a paragraph, a source and evidence links.
-- Mirrored in db/migrations/28-answer-library.sql. If you change one, change the other.
CREATE TABLE answer_library_entries (
    id                    text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id             text NOT NULL REFERENCES tenants(id),
    title                 text NOT NULL,
    question_text         text NOT NULL,
    question_norm         text NOT NULL,          -- lower-cased, punctuation stripped, spaces collapsed
    response_value        text NOT NULL CHECK (response_value IN ('yes', 'partial', 'no', 'na')),
    answer_text           text,
    na_justification      text,
    status                text NOT NULL DEFAULT 'DRAFT'
                              CHECK (status IN ('DRAFT', 'APPROVED', 'RETIRED')),
    source_assessment_id  text,
    source_question_id    text,
    source_note           text,
    approved_by_user_id   text REFERENCES users(id),
    approved_at           iso_ts,
    retired_at            iso_ts,
    created_by_user_id    text REFERENCES users(id),
    created_at            iso_ts NOT NULL DEFAULT now_iso(),
    updated_at            iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT ale_na_needs_justification CHECK (response_value <> 'na' OR na_justification IS NOT NULL),
    FOREIGN KEY (source_assessment_id, tenant_id) REFERENCES assessments (id, tenant_id)
        ON DELETE SET NULL (source_assessment_id)
);
CREATE INDEX idx_ale_tenant_norm ON answer_library_entries (tenant_id, question_norm);

CREATE TABLE answer_library_controls (
    tenant_id  text NOT NULL REFERENCES tenants(id),
    entry_id   text NOT NULL,
    control_id text NOT NULL,
    PRIMARY KEY (entry_id, control_id),
    FOREIGN KEY (entry_id, tenant_id)   REFERENCES answer_library_entries (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (control_id, tenant_id) REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE answer_library_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    entry_id    text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY (entry_id, evidence_id),
    FOREIGN KEY (entry_id, tenant_id)    REFERENCES answer_library_entries (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE responses (
    id                        text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                 text NOT NULL REFERENCES tenants(id),
    assessment_id             text NOT NULL,
    question_id               text NOT NULL,
    response_value            text CHECK (response_value IN ('yes', 'partial', 'no', 'na')),
    comment                   text,
    na_justification          text,
    workflow_status           text NOT NULL DEFAULT 'open'
                                  CHECK (workflow_status IN ('open', 'answered', 'ask_pending',
                                                             'actioned', 'validated', 'final')),
    final_status              text CHECK (final_status IN ('compliant', 'partially_compliant',
                                                           'non_compliant', 'not_applicable',
                                                           'clarification')),
    prefilled_from_control_id text,
    -- #28: set when this answer was applied from an answer-library entry (NULL otherwise).
    answer_library_entry_id   text,
    updated_by_user_id        text REFERENCES users(id),
    updated_at                iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (assessment_id, question_id),
    UNIQUE (id, tenant_id),
    UNIQUE (id, assessment_id),                     -- lets finding links prove the response
    FOREIGN KEY (assessment_id, tenant_id)             REFERENCES assessments (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (question_id, tenant_id)               REFERENCES questions   (id, tenant_id),
    FOREIGN KEY (prefilled_from_control_id, tenant_id) REFERENCES controls    (id, tenant_id),
    CONSTRAINT responses_answer_library_entry_fk
        FOREIGN KEY (answer_library_entry_id, tenant_id) REFERENCES answer_library_entries (id, tenant_id)
        ON DELETE SET NULL (answer_library_entry_id)
);

-- Append-only answer history: what we told ICICI in 2025 vs 2026.
CREATE TABLE response_revisions (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id),
    response_id    text NOT NULL,
    rev_no         integer NOT NULL CHECK (rev_no >= 1),
    response_value text,
    comment        text,
    author_user_id text REFERENCES users(id),
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (response_id, rev_no),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (response_id, tenant_id) REFERENCES responses (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE response_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    response_id text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY (response_id, evidence_id),
    FOREIGN KEY (response_id, tenant_id) REFERENCES responses (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence  (id, tenant_id) ON DELETE CASCADE
);

-- P7-S1: an audit point can also point at a policy/register, an incident, or a physical/
-- virtual asset — not just evidence. Three tables mirroring response_evidence's own shape
-- exactly, rather than one polymorphic union (risk_links, above, shows that pattern exists
-- in this schema): response_evidence is the LOCAL precedent for this exact relationship and
-- is already fully wired end to end, so matching it is less schema and less risk than a new
-- pattern. All three attachments are optional, per the request.
CREATE TABLE response_documents (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    response_id text NOT NULL,
    document_id text NOT NULL,
    PRIMARY KEY (response_id, document_id),
    FOREIGN KEY (response_id, tenant_id) REFERENCES responses (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE response_incidents (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    response_id text NOT NULL,
    incident_id text NOT NULL,
    PRIMARY KEY (response_id, incident_id),
    FOREIGN KEY (response_id, tenant_id) REFERENCES responses (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (incident_id, tenant_id) REFERENCES incidents (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE response_assets (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    response_id text NOT NULL,
    asset_id    text NOT NULL,
    PRIMARY KEY (response_id, asset_id),
    FOREIGN KEY (response_id, tenant_id) REFERENCES responses (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id, tenant_id)    REFERENCES assets    (id, tenant_id) ON DELETE CASCADE
);

-- The KSL ask -> action -> validation rounds. author_user_id: auditor guests post here.
CREATE TABLE review_messages (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id),
    assessment_id  text NOT NULL,
    response_id    text,                            -- NULL = assessment-level remark
    author_user_id text NOT NULL REFERENCES users(id),
    author_kind    text NOT NULL CHECK (author_kind IN ('member', 'auditor', 'system')),
    kind           text NOT NULL CHECK (kind IN ('remark', 'ask', 'action', 'validation')),
    body           text NOT NULL,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    resolved_at    iso_ts,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (assessment_id, tenant_id) REFERENCES assessments (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (response_id, tenant_id)   REFERENCES responses   (id, tenant_id) ON DELETE CASCADE
);

-- R9: ORG-LEVEL CAPA. One real-world nonconformity = ONE row, however many banks raise it.
-- risk_score stays a PLAIN column (NOT generated): assessments.py:469 passes it explicitly,
-- and a GENERATED column makes that INSERT fail with 428C9 (the C2 fix).
-- There is deliberately NO "closed needs root_cause" CHECK: FindingPatch cannot supply
-- root_cause, so the constraint would fail 100% of closes (the C3 fix). Enforce in the app
-- once FindingPatch carries it.
-- owner_member_id is KEPT (not renamed to owner_person_id): FindingPatch writes it. The new
-- owner_person_id is additive, for when findings get a real human owner at M10.
CREATE TABLE findings (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id),
    reference           text,
    title               text NOT NULL,
    description         text,
    recommendation      text,
    kind                text CHECK (kind IN ('MINOR_NONCONFORMITY', 'MAJOR_NONCONFORMITY',
                                             'OBSERVATION', 'EXCEPTION')),
    likelihood          integer CHECK (likelihood BETWEEN 1 AND 3),   -- AnnexC 3x3, preserved
    impact              integer CHECK (impact BETWEEN 1 AND 3),
    risk_score          integer,                    -- app-computed (api/scoring.py) — NOT generated
    risk_rating         text CHECK (risk_rating IN ('low', 'medium', 'high', 'clarification')),
    root_cause          text,
    corrective_action   text,
    effectiveness_check text,
    effectiveness_checked_at iso_ts,
    risk_id             text,
    control_id          text,
    status              text NOT NULL DEFAULT 'open'
                            CHECK (status IN ('open', 'remediation', 'closed', 'accepted', 'false_positive')),
    owner_member_id     text REFERENCES tenant_members(id),
    owner_person_id     text,
    due_at              iso_ts,
    closed_at           iso_ts,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, reference),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people   (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (risk_id, tenant_id)         REFERENCES risks    (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (control_id, tenant_id)      REFERENCES controls (id, tenant_id) ON DELETE RESTRICT
);

-- WHERE a finding surfaced. response_id lives HERE, not on findings: "raised in audit A
-- against question Q by U" is a property of the (finding, assessment) PAIRING. The composite
-- FK (response_id, assessment_id) makes citing a KSL response inside an ICICI link impossible.
CREATE TABLE finding_assessments (
    id                text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id         text NOT NULL REFERENCES tenants(id),
    finding_id        text NOT NULL,
    assessment_id     text NOT NULL,
    response_id       text,
    raised_by_user_id text REFERENCES users(id),    -- member OR auditor guest
    raised_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (finding_id, assessment_id),
    UNIQUE (id, tenant_id),
    FOREIGN KEY (finding_id, tenant_id)       REFERENCES findings    (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (assessment_id, tenant_id)    REFERENCES assessments (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (response_id, assessment_id)  REFERENCES responses   (id, assessment_id) ON DELETE SET NULL (response_id)
);


-- =====================================================================================
-- L7 · TRUST PORTAL & PLATFORM
-- =====================================================================================

-- M15. The public compliance portal. The NDA template is just a document.
CREATE TABLE trust_center (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
    slug            text NOT NULL UNIQUE,
    headline        text,
    intro_markdown  text,
    is_published    boolean NOT NULL DEFAULT false,
    nda_document_id text,
    -- #33: framework names + a status word on the public page. The page itself starts
    -- unpublished, so nothing is shown until an admin publishes it.
    show_certifications boolean NOT NULL DEFAULT true,
    created_at      iso_ts NOT NULL DEFAULT now_iso(),
    updated_at      iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);
-- No trust_center_ndas table: an NDA signature is an electronic_signatures row reached by
-- the SAME magic-link engine as employee attestation. D-SIGN's "no identity required"
-- constraint is exactly what lets one engine serve internal AND external signers.

-- A bank's request for one PRIVATE document: REQUESTED -> GRANTED -> (REVOKED).
CREATE TABLE trust_center_document_access (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    trust_center_id      text NOT NULL,
    document_id          text NOT NULL,
    requester_email      email_addr NOT NULL,
    requester_name       text,
    requester_company    text,
    status               text NOT NULL DEFAULT 'REQUESTED'
                             CHECK (status IN ('REQUESTED', 'GRANTED', 'REJECTED', 'REVOKED')),
    nda_signature_id     text,                      -- the gate: see tcda_nda_gate()
    watermark_email      text,                      -- stamped per page for leak attribution
    granted_at           iso_ts,
    granted_by_person_id text,
    expires_at           iso_ts,
    rejected_reason      text,
    revoked_at           iso_ts,
    download_count       integer NOT NULL DEFAULT 0,
    last_downloaded_at   iso_ts,
    -- #33: sha256 of the granted visitor's private access link. The raw token exists only in
    -- the link; rotating it (or revoking the grant) is what stops a leaked link.
    access_token_hash    text,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    -- #33 (decision 4): an NDA signature is required only when the trust page has an NDA
    -- document. That depends on another table, so it is the trigger tcda_nda_gate(), not a CHECK.
    CONSTRAINT tcda_grant_needs_ts CHECK (status <> 'GRANTED' OR granted_at IS NOT NULL),
    FOREIGN KEY (trust_center_id, tenant_id)      REFERENCES trust_center (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (document_id, tenant_id)          REFERENCES documents (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (nda_signature_id, tenant_id)     REFERENCES electronic_signatures (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (granted_by_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE notifications (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id     text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type        text NOT NULL,
    title       text NOT NULL,
    body        text,
    entity_type text,
    entity_id   text,
    read_at     iso_ts,
    created_at  iso_ts NOT NULL DEFAULT now_iso()
);

-- #26. Outbox for outbound email (task reminders, approval requests). Rows are written in the
-- same transaction as the event that causes them and sent after commit, so a mail failure never
-- rolls back the event. dedupe_key makes each reminder or approval mail go out at most once.
-- Mirrored by db/migrations/26-email-deliveries.sql — change both together.
CREATE TABLE email_deliveries (
    id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    recipient   text NOT NULL,
    subject     text NOT NULL,
    body        text NOT NULL,
    template    text NOT NULL,
    entity_type text,
    entity_id   text,
    dedupe_key  text NOT NULL,
    status      text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sending', 'sent', 'failed')),
    attempts    integer NOT NULL DEFAULT 0,
    error       text,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    sent_at     iso_ts,
    UNIQUE (tenant_id, dedupe_key)
);
CREATE INDEX ix_email_deliveries_pending ON email_deliveries (created_at) WHERE status = 'pending';

-- F8/M16. TAMPER-EVIDENT audit log: per-tenant HASH CHAIN, sealed by trigger, append-only.
-- Also the e-signature event trail (no separate electronic_signature_events table — this one
-- is the trail, and unlike Probo's it is tamper-EVIDENT rather than tamper-discouraged).
-- `detail` stays TEXT (app already json.dumps at api/activity.py): raw text is deterministic
-- to hash, and avoids the jsonb key-ordering question entirely.
CREATE TABLE activity_log (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL REFERENCES tenants(id),
    seq             bigint NOT NULL,                -- assigned by the seal trigger
    actor_kind      text NOT NULL DEFAULT 'system'
                        CHECK (actor_kind IN ('member', 'auditor', 'person_token', 'external',
                                              'system', 'platform')),
    actor_user_id   text REFERENCES users(id),
    actor_person_id text,                           -- magic-link actor with NO login (D-SIGN)
    actor_label     text,                           -- an external signer's email
    actor_ip        inet,
    action          text NOT NULL,                  -- response.updated | evidence.uploaded | document.signed
    entity_type     text,
    entity_id       text,
    detail          text,                           -- JSON (app-serialised)
    prev_hash       text,                           -- NULL only for a tenant's genesis row
    entry_hash      text NOT NULL,
    created_at      iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (tenant_id, seq),
    FOREIGN KEY (actor_person_id, tenant_id) REFERENCES people (id, tenant_id)
);


-- =====================================================================================
-- CROSS-LAYER FKs — added last (dependency cycles / forward references)
-- =====================================================================================
-- P4: tenants is declared before users, so its owner FK lands here.
ALTER TABLE tenants ADD CONSTRAINT tenants_super_admin_fk
    FOREIGN KEY (super_admin_user_id) REFERENCES users (id) ON DELETE SET NULL;

-- P6: an organisation's logo must be a file that BELONGS to it. The composite reference onto
-- files (id, tenant_id) is what enforces that — a plain FK on id alone would happily let one
-- tenant point at another tenant's upload, which is a cross-tenant read through an <img>.
-- SET NULL on delete: losing the logo is a cosmetic problem, blocking the file's deletion is
-- an operational one.
-- The column list on SET NULL is load-bearing: `id` is this table's primary key, so a bare
-- ON DELETE SET NULL would try to null it and fail. Same fix as tenant_members_role_fk below.
ALTER TABLE tenants ADD CONSTRAINT tenants_logo_fk
    FOREIGN KEY (logo_file_id, id) REFERENCES files (id, tenant_id)
    ON DELETE SET NULL (logo_file_id);

-- P4-S2: a member's role must belong to the SAME organisation as the membership.
ALTER TABLE tenant_members ADD CONSTRAINT tenant_members_role_fk
    FOREIGN KEY (role_id, tenant_id) REFERENCES roles (id, tenant_id) ON DELETE SET NULL (role_id);

ALTER TABLE documents ADD CONSTRAINT documents_current_version_fk
    FOREIGN KEY (current_published_version_id, tenant_id)
    REFERENCES document_versions (id, tenant_id) ON DELETE SET NULL (current_published_version_id);

ALTER TABLE document_approval_decisions ADD CONSTRAINT dad_esig_fk
    FOREIGN KEY (e_signature_id, tenant_id) REFERENCES electronic_signatures (id, tenant_id) ON DELETE RESTRICT;

ALTER TABLE signing_tokens ADD CONSTRAINT st_target_signature_fk
    FOREIGN KEY (document_signature_id, tenant_id)
    REFERENCES document_signatures (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE signing_tokens ADD CONSTRAINT st_target_approval_fk
    FOREIGN KEY (document_approval_decision_id, tenant_id)
    REFERENCES document_approval_decisions (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE signing_tokens ADD CONSTRAINT st_target_trust_fk
    FOREIGN KEY (trust_access_id, tenant_id)
    REFERENCES trust_center_document_access (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE policy_template_clauses ADD CONSTRAINT ptc_document_fk
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE documents ADD CONSTRAINT documents_created_from_fk
    FOREIGN KEY (created_from_document_id, tenant_id) REFERENCES documents (id, tenant_id)
    ON DELETE SET NULL (created_from_document_id);

ALTER TABLE statements_of_applicability ADD CONSTRAINT soa_document_fk
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE RESTRICT;

ALTER TABLE risk_links ADD CONSTRAINT rl_control_fk
    FOREIGN KEY (control_id, tenant_id)     REFERENCES controls      (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE risk_links ADD CONSTRAINT rl_document_fk
    FOREIGN KEY (document_id, tenant_id)    REFERENCES documents     (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE risk_links ADD CONSTRAINT rl_obligation_fk
    FOREIGN KEY (obligation_id, tenant_id)  REFERENCES obligations   (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE risk_links ADD CONSTRAINT rl_asset_fk
    FOREIGN KEY (asset_id, tenant_id)       REFERENCES assets        (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE risk_links ADD CONSTRAINT rl_third_party_fk
    FOREIGN KEY (third_party_id, tenant_id) REFERENCES third_parties (id, tenant_id) ON DELETE CASCADE;
ALTER TABLE risk_links ADD CONSTRAINT rl_incident_fk
    FOREIGN KEY (incident_id, tenant_id)    REFERENCES incidents     (id, tenant_id) ON DELETE CASCADE;

ALTER TABLE assets ADD CONSTRAINT assets_vendor_fk
    FOREIGN KEY (vendor_third_party_id, tenant_id) REFERENCES third_parties (id, tenant_id) ON DELETE RESTRICT;
ALTER TABLE obligations ADD CONSTRAINT obligations_clause_fk
    FOREIGN KEY (clause_id, tenant_id) REFERENCES framework_clauses (id, tenant_id) ON DELETE SET NULL (clause_id);
ALTER TABLE training_assignments ADD CONSTRAINT ta_evidence_fk
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE RESTRICT;
ALTER TABLE evidence ADD CONSTRAINT evidence_source_task_run_fk
    FOREIGN KEY (source_task_run_id, tenant_id) REFERENCES task_runs (id, tenant_id)
    ON DELETE SET NULL (source_task_run_id);
ALTER TABLE third_party_assessments ADD CONSTRAINT tpa_evidence_fk
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE RESTRICT;
ALTER TABLE access_review_campaigns ADD CONSTRAINT arc_document_fk
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE RESTRICT;
ALTER TABLE trust_center ADD CONSTRAINT tc_nda_document_fk
    FOREIGN KEY (nda_document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE RESTRICT;
ALTER TABLE tasks ADD CONSTRAINT tasks_document_fk
    FOREIGN KEY (document_id, tenant_id) REFERENCES documents (id, tenant_id) ON DELETE SET NULL (document_id);
-- P4-S9: assessments is declared after tasks, so this FK cannot be inline. SET NULL for the
-- same reason as tasks_document_fk above — no assessment-delete endpoint exists today, but
-- one might, and a task should survive the audit that raised it.
ALTER TABLE tasks ADD CONSTRAINT tasks_assessment_fk
    FOREIGN KEY (assessment_id, tenant_id) REFERENCES assessments (id, tenant_id) ON DELETE SET NULL (assessment_id);


-- =====================================================================================
-- INVARIANTS THE DATABASE ENFORCES (not app convention)
-- =====================================================================================

-- P4: exactly one DRAFT per document, ever.
CREATE UNIQUE INDEX uq_document_single_draft ON document_versions (document_id) WHERE status = 'DRAFT';
-- One open approval round per version.
CREATE UNIQUE INDEX uq_approval_single_open  ON document_approvals (document_version_id) WHERE status = 'PENDING';
-- One live GENERATED document per generator per tenant (no two Risk Lists). Not for 'soa':
-- every framework has its own SoA document (#29), pinned by statements_of_applicability.document_id.
CREATE UNIQUE INDEX uq_one_generator_doc ON documents (tenant_id, generator_key)
    WHERE generator_key IS NOT NULL AND generator_key <> 'soa' AND status = 'ACTIVE';
-- #29: a built-in template is copied into an organisation at most once.
CREATE UNIQUE INDEX uq_documents_template_source ON documents (tenant_id, template_source_key)
    WHERE template_source_key IS NOT NULL;
CREATE INDEX idx_documents_created_from ON documents (tenant_id, created_from_document_id)
    WHERE created_from_document_id IS NOT NULL;
-- One live guest grant per auditor per assessment — PARTIAL, so a revoked auditor can be
-- re-invited. This REPLACES the ported unconditional UNIQUE (assessment_id, user_id).
CREATE UNIQUE INDEX uq_guest_live ON assessment_guests (assessment_id, user_id) WHERE revoked_at IS NULL;
-- One trust-portal access grant per (document, requester) that is still live.
CREATE UNIQUE INDEX uq_trust_access_live ON trust_center_document_access (document_id, requester_email)
    WHERE status IN ('REQUESTED', 'GRANTED');
CREATE UNIQUE INDEX uq_trust_access_token ON trust_center_document_access (access_token_hash)
    WHERE access_token_hash IS NOT NULL;

-- ---- tenant_id inheritance: NOT NULL tenant_id at ZERO app cost -----------------------
-- Every one of these child tables is INSERTed by the live API WITHOUT a tenant_id
-- (verified: assessments.py:196/204/433, tasks.py:61, tasks_engine.py:51/104,
-- templates.py import path). Without these triggers, composite-FK tenancy would break
-- every one of those writes with a NOT NULL violation.
CREATE TRIGGER trg_responses_tenant          BEFORE INSERT ON responses
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('assessments', 'assessment_id');
CREATE TRIGGER trg_response_revisions_tenant BEFORE INSERT ON response_revisions
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('responses', 'response_id');
CREATE TRIGGER trg_response_evidence_tenant  BEFORE INSERT ON response_evidence
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('responses', 'response_id');
-- P7-S1: response_documents/incidents/assets INSERT the same way link_evidence does
-- (api/routers/assessments.py) — no tenant_id in the values() call — so they need the
-- same trigger response_evidence has, or every link_document/incident/asset call 500s on
-- the NOT NULL violation. Caught by pytest, not by inspection: this project has no
-- Alembic, so a schema.sql edit without the matching trigger looks correct on read.
CREATE TRIGGER trg_response_documents_tenant BEFORE INSERT ON response_documents
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('responses', 'response_id');
CREATE TRIGGER trg_response_incidents_tenant BEFORE INSERT ON response_incidents
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('responses', 'response_id');
CREATE TRIGGER trg_response_assets_tenant    BEFORE INSERT ON response_assets
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('responses', 'response_id');
CREATE TRIGGER trg_review_messages_tenant    BEFORE INSERT ON review_messages
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('assessments', 'assessment_id');
CREATE TRIGGER trg_finding_assessments_tenant BEFORE INSERT ON finding_assessments
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('assessments', 'assessment_id');
CREATE TRIGGER trg_task_runs_tenant          BEFORE INSERT ON task_runs
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('tasks', 'task_id');
CREATE TRIGGER trg_questions_tenant          BEFORE INSERT ON questions
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('templates', 'template_id');
CREATE TRIGGER trg_template_sections_tenant  BEFORE INSERT ON template_sections
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('templates', 'template_id');
CREATE TRIGGER trg_qcm_tenant                BEFORE INSERT ON question_control_map
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('questions', 'question_id');
CREATE TRIGGER trg_scoring_configs_tenant    BEFORE INSERT ON scoring_configs
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('templates', 'template_id');
CREATE TRIGGER trg_assessment_guests_tenant  BEFORE INSERT ON assessment_guests
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('assessments', 'assessment_id');
CREATE TRIGGER trg_evidence_controls_tenant  BEFORE INSERT ON evidence_controls
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('evidence', 'evidence_id');
CREATE TRIGGER trg_incident_events_tenant    BEFORE INSERT ON incident_events
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('incidents', 'incident_id');
CREATE TRIGGER trg_incident_evidence_tenant  BEFORE INSERT ON incident_evidence
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('incidents', 'incident_id');
CREATE TRIGGER trg_risk_evidence_tenant      BEFORE INSERT ON risk_evidence
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('risks', 'risk_id');
CREATE TRIGGER trg_cer_tenant                BEFORE INSERT ON control_evidence_requirements
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('controls', 'control_id');
CREATE TRIGGER trg_policy_versions_tenant    BEFORE INSERT ON policy_versions
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('policies', 'policy_id');
-- NOTE: `findings` gets NO inheritance trigger. It is now org-level (R9) and has no single
-- parent to inherit from — so create_finding() MUST pass tenant_id explicitly. That handler
-- is being rewritten anyway (the C1 fix); adding tenant_id is one line of that same change.

-- ---- append-only enforcement ---------------------------------------------------------
-- UPDATE denied on all four. DELETE denied only on activity_log, whose tenant FK is
-- RESTRICT and which nothing cascades into. The other three sit under ON DELETE CASCADE
-- parents; denying their DELETE would make assessments/campaigns permanently undeletable
-- with an opaque error (the M6 fix).
CREATE TRIGGER trg_activity_immutable BEFORE UPDATE OR DELETE ON activity_log
    FOR EACH ROW EXECUTE FUNCTION deny_change();
CREATE TRIGGER trg_rev_immutable      BEFORE UPDATE ON response_revisions
    FOR EACH ROW EXECUTE FUNCTION deny_update();
CREATE TRIGGER trg_esig_immutable     BEFORE UPDATE ON electronic_signatures
    FOR EACH ROW EXECUTE FUNCTION deny_update();
CREATE TRIGGER trg_ard_immutable      BEFORE UPDATE ON access_review_decisions
    FOR EACH ROW EXECUTE FUNCTION deny_update();
-- P4-S7. Same reasoning: UPDATE denied (the timeline is tamper-evident), DELETE allowed
-- because incident_events cascades from incidents.
CREATE TRIGGER trg_incident_events_immutable BEFORE UPDATE ON incident_events
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- ---- trust-page NDA gate (#33, decision 4) ---------------------------------------------
-- A grant needs an NDA signature only when the organisation's trust page names an NDA
-- document. Checked when a row is created or moves TO 'GRANTED', not on every later update, so
-- download counting and revoking an existing grant never trip it. SECURITY DEFINER because it
-- must always see the trust_center row: run as app_rw with no tenant scope it would read "no
-- NDA" and let the grant through. It reads that one row by key and nothing else.
-- Mirrored in db/migrations/33-trust-center.sql.
CREATE FUNCTION tcda_nda_gate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    IF NEW.status = 'GRANTED' AND NEW.nda_signature_id IS NULL
       AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'GRANTED')
       AND EXISTS (SELECT 1 FROM trust_center tc
                    WHERE tc.id = NEW.trust_center_id AND tc.nda_document_id IS NOT NULL) THEN
        RAISE EXCEPTION 'this organisation requires a signed NDA before access is granted'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'tcda_grant_needs_nda';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_tcda_nda_gate BEFORE INSERT OR UPDATE ON trust_center_document_access
    FOR EACH ROW EXECUTE FUNCTION tcda_nda_gate();

-- ---- the hash chain ------------------------------------------------------------------
-- Hashes the FULL actor tuple. For a login-less magic-link signer both actor_user_id and
-- actor_person_id are NULL and actor_label (the external signer's email) is the ONLY
-- identity in the row — leaving it unsealed would let an external NDA signer's identity and
-- IP be rewritten while the chain still verified, exactly where D-SIGN needs it to hold
-- (the C5 fix).
CREATE FUNCTION activity_entry_hash(
    p_prev text, p_tenant text, p_seq bigint, p_actor_kind text, p_user text, p_person text,
    p_label text, p_ip inet, p_action text, p_etype text, p_eid text, p_detail text, p_created text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT sha256_hex(concat_ws(U&'\0001',
        coalesce(p_prev, ''), p_tenant, p_seq::text, p_actor_kind, coalesce(p_user, ''),
        coalesce(p_person, ''), coalesce(p_label, ''), coalesce(host(p_ip), ''), p_action,
        coalesce(p_etype, ''), coalesce(p_eid, ''), coalesce(p_detail, ''), p_created)) $$;

CREATE FUNCTION activity_log_seal() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE prev_seq bigint; prev_h text;
BEGIN
    -- a chain cannot be appended concurrently
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id, 0));
    SELECT seq, entry_hash INTO prev_seq, prev_h
      FROM activity_log WHERE tenant_id = NEW.tenant_id ORDER BY seq DESC LIMIT 1;
    NEW.seq       := coalesce(prev_seq, 0) + 1;
    NEW.prev_hash := prev_h;
    NEW.entry_hash := activity_entry_hash(NEW.prev_hash, NEW.tenant_id, NEW.seq, NEW.actor_kind,
                                          NEW.actor_user_id, NEW.actor_person_id, NEW.actor_label,
                                          NEW.actor_ip, NEW.action, NEW.entity_type,
                                          NEW.entity_id, NEW.detail, NEW.created_at);
    RETURN NEW;
END $$;
CREATE TRIGGER trg_activity_seal BEFORE INSERT ON activity_log
    FOR EACH ROW EXECUTE FUNCTION activity_log_seal();

-- Nightly verification; ship the (empty) output to the auditor.
-- security_invoker: see the VIEWS section below (#55).
CREATE VIEW v_activity_chain_breaks WITH (security_invoker = true) AS
SELECT a.tenant_id, a.seq, 'entry_hash mismatch' AS problem
  FROM activity_log a
 WHERE a.entry_hash <> activity_entry_hash(a.prev_hash, a.tenant_id, a.seq, a.actor_kind,
        a.actor_user_id, a.actor_person_id, a.actor_label, a.actor_ip, a.action,
        a.entity_type, a.entity_id, a.detail, a.created_at)
UNION ALL
SELECT a.tenant_id, a.seq, 'prev_hash mismatch'
  FROM activity_log a
 WHERE a.prev_hash IS DISTINCT FROM
       (SELECT p.entry_hash FROM activity_log p WHERE p.tenant_id = a.tenant_id AND p.seq = a.seq - 1);

-- ---- D-APPROVAL: M-of-N is enforced by the DB, not by convention ----------------------
-- A version cannot reach PUBLISHED unless its approval round collected >= threshold_required
-- APPROVED decisions. This also blocks the "minor version publish silently bypasses
-- approval + re-attestation" hole D-APPROVAL calls out (the M3 fix).
CREATE FUNCTION assert_publish_approved() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE need integer; got integer;
BEGIN
    IF NEW.status = 'PUBLISHED' AND OLD.status IS DISTINCT FROM 'PUBLISHED' THEN
        SELECT a.threshold_required,
               (SELECT count(*) FROM document_approval_decisions d
                 WHERE d.approval_id = a.id AND d.state = 'APPROVED')
          INTO need, got
          FROM document_approvals a
         WHERE a.document_version_id = NEW.id AND a.status <> 'CANCELLED'
         -- id DESC: deterministic tiebreaker so this matches the app's _latest_approval
         -- exactly. opened_at is second-resolution; without a tiebreaker guard and trigger
         -- could pick different tied rows and disagree (a spurious 500 / block).
         ORDER BY a.opened_at DESC, a.id DESC LIMIT 1;
        IF need IS NULL THEN
            RAISE EXCEPTION 'version % cannot be published: no approval round', NEW.id;
        END IF;
        IF got < need THEN
            RAISE EXCEPTION 'version % cannot be published: % of % approvals', NEW.id, got, need;
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_dv_publish_approved BEFORE UPDATE ON document_versions
    FOR EACH ROW EXECUTE FUNCTION assert_publish_approved();

-- M-of-N sanity: threshold can never exceed the number of approvers invited. Deferred, so
-- it is checked at COMMIT — after the decision rows have been inserted alongside the round.
-- M3 FIX (was: looped every PENDING approval in the whole DB, so an unrelated tenant's
-- half-built round could fail your commit). Scope strictly to the row that fired.
CREATE FUNCTION assert_threshold_le_approvers() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE n integer;
BEGIN
    SELECT count(*) INTO n FROM document_approval_decisions d WHERE d.approval_id = NEW.id;
    IF NEW.threshold_required > n THEN
        RAISE EXCEPTION 'approval %: threshold % exceeds % approvers', NEW.id, NEW.threshold_required, n;
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER trg_mofn_sane AFTER INSERT OR UPDATE ON document_approvals
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION assert_threshold_le_approvers();

-- M5 FIX: a PUBLISHED version's bytes are what people approved and signed. Freeze them.
-- Metadata (status→SUPERSEDED, published_at, file_id, updated_at) may still change; the
-- signed content / version number cannot, once the version has ever been published.
CREATE FUNCTION freeze_published_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- content_format is frozen too: content_sha256 covers `content` alone, so flipping the
    -- format on a published, attested version would change how the signed bytes render
    -- while leaving the hash — and therefore the signature — apparently intact.
    IF OLD.status IN ('PUBLISHED', 'SUPERSEDED')
       AND (NEW.content IS DISTINCT FROM OLD.content
            OR NEW.content_format IS DISTINCT FROM OLD.content_format
            OR NEW.major IS DISTINCT FROM OLD.major
            OR NEW.minor IS DISTINCT FROM OLD.minor) THEN
        RAISE EXCEPTION 'version %.% is published and immutable; its content cannot change',
            OLD.major, OLD.minor;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_dv_freeze BEFORE UPDATE ON document_versions
    FOR EACH ROW EXECUTE FUNCTION freeze_published_version();

-- ---- flag_count stays true to the flag rows ------------------------------------------
CREATE FUNCTION sync_flag_count() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE eid text;
BEGIN
    eid := coalesce(NEW.entry_id, OLD.entry_id);
    UPDATE access_review_entries e
       SET flag_count = (SELECT count(*) FROM access_review_entry_flags f WHERE f.entry_id = eid)
     WHERE e.id = eid;
    RETURN NULL;
END $$;
CREATE TRIGGER trg_flag_count AFTER INSERT OR DELETE ON access_review_entry_flags
    FOR EACH ROW EXECUTE FUNCTION sync_flag_count();

-- ---- updated_at maintenance (NEW tables only) ----------------------------------------
-- Ported tables are excluded on purpose: the app already sets updated_at itself, and
-- tenants/templates have no updated_at column at all (a blanket trigger would raise on
-- every UPDATE). scoring_configs IS included — it has updated_at and was missed by draft B.
DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['people', 'trainings', 'training_assignments', 'risks', 'assets',
      'data_items', 'third_parties', 'third_party_assessments', 'obligations', 'incidents',
      'access_review_campaigns', 'access_review_entries', 'frameworks',
      'statements_of_applicability', 'documents', 'document_versions', 'findings',
      'trust_center', 'trust_center_document_access']
  LOOP
    EXECUTE format('CREATE TRIGGER trg_%s_updated BEFORE UPDATE ON %I
                    FOR EACH ROW EXECUTE FUNCTION set_updated_at()', t, t);
  END LOOP;
END $$;


-- =====================================================================================
-- INDEXES — every one serves a named screen, queue or join.
-- ISO-8601 TEXT sorts chronologically, so these btrees answer date ranges exactly.
-- =====================================================================================

-- ---- ported access paths (kept 1:1 with db/schema.sql) --------------------------------
CREATE INDEX idx_members_tenant       ON tenant_members (tenant_id);
CREATE INDEX idx_members_user         ON tenant_members (user_id);
CREATE INDEX idx_files_tenant         ON files (tenant_id);
CREATE INDEX idx_domains_tenant       ON domains (tenant_id);
CREATE INDEX idx_controls_tenant      ON controls (tenant_id);
CREATE INDEX idx_controls_domain      ON controls (domain_id);
CREATE INDEX idx_policies_tenant      ON policies (tenant_id);
CREATE INDEX idx_policies_review      ON policies (next_review_at);
CREATE INDEX idx_polversions_policy   ON policy_versions (policy_id);
CREATE INDEX idx_evidence_tenant      ON evidence (tenant_id);
CREATE INDEX idx_templates_tenant     ON templates (tenant_id);
CREATE INDEX idx_sections_template    ON template_sections (template_id);
CREATE INDEX idx_assessments_tenant   ON assessments (tenant_id);
CREATE INDEX idx_guests_assessment    ON assessment_guests (assessment_id);
CREATE INDEX idx_guests_user          ON assessment_guests (user_id);
CREATE INDEX idx_responses_assessment ON responses (assessment_id);
CREATE INDEX idx_revisions_response   ON response_revisions (response_id);
CREATE INDEX idx_messages_assessment  ON review_messages (assessment_id);
CREATE INDEX idx_tasks_tenant         ON tasks (tenant_id);
CREATE INDEX idx_taskruns_task        ON task_runs (task_id);
CREATE INDEX idx_notifications_user   ON notifications (user_id, read_at);
CREATE INDEX idx_activity_tenant      ON activity_log (tenant_id, created_at);

-- ---- DASHBOARD QUEUES (partial: index only rows a queue can ever return) --------------
CREATE INDEX ix_evidence_expiring   ON evidence (tenant_id, valid_until)
    WHERE state = 'FULFILLED' AND valid_until IS NOT NULL;              -- ***D-MOAT***
CREATE INDEX ix_evidence_gaps       ON evidence (tenant_id, due_at)     WHERE state = 'REQUESTED';
CREATE INDEX ix_taskruns_due        ON task_runs (tenant_id, due_at)    WHERE status IN ('pending', 'overdue');
CREATE INDEX ix_tasks_due           ON tasks (tenant_id, next_due_at)   WHERE status = 'active';
CREATE INDEX ix_policies_due        ON policies (tenant_id, next_review_at) WHERE status = 'active';
CREATE INDEX ix_documents_review    ON documents (tenant_id, next_review_at)
    WHERE status = 'ACTIVE' AND next_review_at IS NOT NULL;
CREATE INDEX ix_messages_open_ask   ON review_messages (tenant_id, assessment_id)
    WHERE kind = 'ask' AND resolved_at IS NULL;                         -- open auditor asks
CREATE INDEX ix_responses_ask       ON responses (tenant_id, workflow_status)
    WHERE workflow_status = 'ask_pending';
CREATE INDEX ix_signatures_pending  ON document_signatures (tenant_id, due_at) WHERE state = 'REQUESTED';
CREATE INDEX ix_approvals_pending   ON document_approval_decisions (tenant_id, approver_person_id)
    WHERE state = 'PENDING';
CREATE INDEX ix_tpa_expiring        ON third_party_agreements (tenant_id, valid_until) WHERE valid_until IS NOT NULL;
CREATE INDEX ix_tpassess_expiring   ON third_party_assessments (tenant_id, expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX ix_obligations_review  ON obligations (tenant_id, next_review_date) WHERE next_review_date IS NOT NULL;
CREATE INDEX ix_risks_review        ON risks (tenant_id, next_review_at) WHERE status = 'OPEN';
CREATE INDEX ix_training_due        ON training_assignments (tenant_id, due_at) WHERE status IN ('ASSIGNED', 'OVERDUE');
CREATE INDEX ix_findings_open       ON findings (tenant_id, due_at) WHERE status IN ('open', 'remediation');
CREATE INDEX ix_are_pending         ON access_review_entries (tenant_id, campaign_id, flag_count DESC)
    WHERE decision = 'PENDING';
CREATE INDEX ix_notifications_unread ON notifications (user_id, created_at DESC) WHERE read_at IS NULL;
CREATE INDEX ix_trust_pending       ON trust_center_document_access (tenant_id, created_at) WHERE status = 'REQUESTED';
CREATE INDEX ix_tokens_live         ON signing_tokens (tenant_id, expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- ---- GENERATED-document drift probes (M11) -------------------------------------------
CREATE INDEX ix_risks_touched         ON risks (tenant_id, updated_at);
CREATE INDEX ix_assets_touched        ON assets (tenant_id, updated_at);
CREATE INDEX ix_data_items_touched    ON data_items (tenant_id, updated_at);
CREATE INDEX ix_third_parties_touched ON third_parties (tenant_id, updated_at);
CREATE INDEX ix_incidents_touched     ON incidents (tenant_id, updated_at);
CREATE INDEX ix_obligations_touched   ON obligations (tenant_id, updated_at);
CREATE INDEX ix_findings_touched      ON findings (tenant_id, updated_at);
CREATE INDEX ix_ta_touched            ON training_assignments (tenant_id, updated_at);
CREATE INDEX ix_ta_person             ON training_assignments (tenant_id, person_id);

-- ---- THE CROSSWALK + navigation ------------------------------------------------------
CREATE INDEX idx_qcm_question     ON question_control_map (question_id);
CREATE INDEX idx_qcm_control      ON question_control_map (control_id);
CREATE INDEX ix_qcm_confirmed     ON question_control_map (control_id) WHERE status = 'confirmed';
CREATE INDEX idx_questions_template ON questions (template_id, sort_order);
CREATE INDEX ix_people_dept       ON people (tenant_id, department) WHERE state = 'ACTIVE';
CREATE INDEX ix_people_manager    ON people (tenant_id, manager_id);
CREATE INDEX ix_controls_domain   ON controls (tenant_id, domain_id) WHERE status = 'active';
CREATE INDEX ix_cer_control       ON control_evidence_requirements (control_id);
CREATE INDEX ix_evidence_requirement ON evidence (requirement_id) WHERE requirement_id IS NOT NULL;
CREATE INDEX idx_messages_response ON review_messages (response_id, created_at);
CREATE INDEX ix_dv_document       ON document_versions (document_id, major DESC, minor DESC);
CREATE INDEX ix_ec_control        ON evidence_controls (control_id);
CREATE INDEX ix_re_evidence       ON response_evidence (evidence_id);
CREATE INDEX ix_ccm_clause        ON control_clause_map (clause_id);
-- the PK covers the control_id leg; these index the reverse lookups
CREATE INDEX ix_cd_document       ON control_documents (document_id);
CREATE INDEX ix_com_obligation    ON control_obligation_map (obligation_id);
-- P4-S7. The timeline is always read incident-then-chronological; the two joins' PKs
-- already cover their first leg, so these index the reverse (evidence -> where used).
CREATE INDEX ix_incident_events_incident   ON incident_events   (incident_id, occurred_at);
CREATE INDEX ix_incident_evidence_evidence ON incident_evidence (evidence_id);
CREATE INDEX ix_risk_evidence_evidence     ON risk_evidence     (evidence_id);
CREATE INDEX ix_clauses_framework ON framework_clauses (framework_id, sort_order);
CREATE INDEX ix_risk_links_risk   ON risk_links (risk_id);
-- One link per (risk, target): backs the app's dedupe so a concurrent double-click can't
-- land two identical links (which would double the reverse-nav count). num_nonnulls=1 is
-- guaranteed by rl_exactly_one, so coalesce() resolves to the single target id.
CREATE UNIQUE INDEX uq_risk_link_target ON risk_links
    (risk_id, target_kind, coalesce(control_id, document_id, obligation_id,
                                    asset_id, third_party_id, incident_id));
CREATE INDEX ix_fa_assessment     ON finding_assessments (assessment_id);
CREATE INDEX ix_fa_finding        ON finding_assessments (finding_id);
CREATE INDEX ix_tp_parent         ON third_parties (tenant_id, parent_third_party_id)
    WHERE parent_third_party_id IS NOT NULL;                            -- the 4th-party chain
CREATE INDEX ix_ds_version        ON document_signatures (document_version_id);
CREATE INDEX ix_audiences_document ON document_audiences (document_id);
CREATE INDEX ix_activity_entity   ON activity_log (tenant_id, entity_type, entity_id);
CREATE INDEX ix_activity_recent   ON activity_log (tenant_id, created_at DESC);

-- ---- containment ----------------------------------------------------------------------
CREATE INDEX ix_assets_datatypes ON assets USING gin (data_types_stored);
CREATE INDEX ix_tp_certs         ON third_parties USING gin (certifications);
CREATE INDEX ix_tp_countries     ON third_parties USING gin (countries);
CREATE INDEX ix_are_roles        ON access_review_entries USING gin (roles);


-- ══ 1.4.0 #68 — certificates, licences and subscriptions ═════════════════════════════
-- Mirrors db/migrations/68-certificates-licenses.sql; change both together. Sits before the
-- VIEWS and the final RLS loop so a fresh build gets tenant_isolation on all four tables.
-- The expiry badge (valid / expiring_30 / … / renewed) is computed by the API, never stored.
-- `reference` is a serial, licence ID or contract number. Never a licence KEY or private key:
-- this table is readable by anyone with certificates.view.
CREATE TABLE certificates_licenses (
    id                      text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id               text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                    text NOT NULL,
    kind                    text NOT NULL
                            CHECK (kind IN ('TLS_CERTIFICATE', 'SOFTWARE_LICENSE', 'SUBSCRIPTION', 'OTHER')),
    issuer_vendor           text,
    vendor_third_party_id   text,
    version                 text,
    reference               text,
    common_name             text,
    subject_alt_names       text[] NOT NULL DEFAULT '{}',
    seats                   integer CHECK (seats IS NULL OR seats >= 0),
    start_date              iso_ts,
    expiry_date             iso_ts,                 -- NULL = perpetual
    renewal_owner_person_id text,
    lifecycle_status        text NOT NULL DEFAULT 'ACTIVE'
                            CHECK (lifecycle_status IN ('ACTIVE', 'RENEWED', 'RETIRED')),
    renewed_by_id           text,
    auto_renew              boolean NOT NULL DEFAULT false,
    cost_amount             numeric(12,2),
    cost_currency           text,
    notes                   text,
    file_id                 text,
    created_by_user_id      text REFERENCES users(id) ON DELETE SET NULL,
    created_at              iso_ts NOT NULL DEFAULT now_iso(),
    updated_at              iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT certs_renewed_has_successor CHECK (lifecycle_status <> 'RENEWED' OR renewed_by_id IS NOT NULL),
    CONSTRAINT certs_dates_ordered CHECK (start_date IS NULL OR expiry_date IS NULL OR start_date <= expiry_date),
    CONSTRAINT certs_not_own_successor CHECK (renewed_by_id IS DISTINCT FROM id),
    CONSTRAINT certs_vendor_fk FOREIGN KEY (vendor_third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE SET NULL (vendor_third_party_id),
    CONSTRAINT certs_owner_fk FOREIGN KEY (renewal_owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    -- Deleting a successor would leave its predecessor RENEWED with no successor, which the
    -- CHECK above refuses; the API reverts the predecessor to ACTIVE first.
    CONSTRAINT certs_renewed_by_fk FOREIGN KEY (renewed_by_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE SET NULL (renewed_by_id),
    CONSTRAINT certs_file_fk FOREIGN KEY (file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);
CREATE INDEX ix_certs_expiry ON certificates_licenses (tenant_id, expiry_date)
    WHERE lifecycle_status = 'ACTIVE' AND expiry_date IS NOT NULL;
CREATE INDEX ix_certs_tenant ON certificates_licenses (tenant_id, kind);
CREATE TRIGGER trg_certificates_licenses_updated BEFORE UPDATE ON certificates_licenses
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- The applications, systems and services a certificate or licence supports.
CREATE TABLE certificate_assets (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    certificate_id text NOT NULL,
    asset_id       text NOT NULL,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (certificate_id, asset_id),
    CONSTRAINT cert_assets_cert_fk FOREIGN KEY (certificate_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT cert_assets_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ix_cert_assets_asset ON certificate_assets (asset_id);
CREATE TRIGGER trg_certificate_assets_tenant BEFORE INSERT ON certificate_assets
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('certificates_licenses', 'certificate_id');

CREATE TABLE certificate_data_items (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    certificate_id text NOT NULL,
    data_item_id   text NOT NULL,
    created_at     iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (certificate_id, data_item_id),
    CONSTRAINT cert_data_cert_fk FOREIGN KEY (certificate_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT cert_data_item_fk FOREIGN KEY (data_item_id, tenant_id)
        REFERENCES data_items (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ix_cert_data_items_item ON certificate_data_items (data_item_id);
CREATE TRIGGER trg_certificate_data_items_tenant BEFORE INSERT ON certificate_data_items
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('certificates_licenses', 'certificate_id');

-- Each (certificate, expiry date, threshold) alerts once, the same idea as webhook_expiry_marks.
-- Keyed by expiry_date so a corrected or extended expiry starts a fresh 90/60/30/0 cycle.
CREATE TABLE certificate_expiry_marks (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    certificate_id text NOT NULL,
    expiry_date    iso_ts NOT NULL,
    threshold_days smallint NOT NULL CHECK (threshold_days IN (90, 60, 30, 0)),
    notified_at    iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (certificate_id, expiry_date, threshold_days),
    CONSTRAINT cert_marks_cert_fk FOREIGN KEY (certificate_id, tenant_id)
        REFERENCES certificates_licenses (id, tenant_id) ON DELETE CASCADE
);
CREATE TRIGGER trg_certificate_expiry_marks_tenant BEFORE INSERT ON certificate_expiry_marks
    FOR EACH ROW EXECUTE FUNCTION inherit_tenant('certificates_licenses', 'certificate_id');
-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already
-- has app_rw in step with what 68 asserts.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON certificates_licenses, certificate_assets,
              certificate_data_items, certificate_expiry_marks TO app_rw;
    END IF;
END $$;


-- =====================================================================================
-- ══ 1.4.0 #66 ══ RISK ASSESSMENT — methodology, treatment actions, reviews, approval
-- Mirrored by db/migrations/66-risk-assessment.sql. If you change one, change the other.
-- =====================================================================================

-- Approval workflow on the risk itself. Every pre-1.4.0 risk starts as DRAFT: none was ever
-- approved in the tool, and backfilling APPROVED would claim a sign-off that never happened.
-- review_reminded_for is the job's dedupe marker (api/jobs/risk_reviews.py): the review date a
-- due-soon reminder went out for, or the day an overdue one did.
ALTER TABLE risks
    ADD COLUMN approval_status text NOT NULL DEFAULT 'DRAFT'
        CONSTRAINT risks_approval_status_check
        CHECK (approval_status IN ('DRAFT', 'SUBMITTED', 'APPROVED', 'ACCEPTED')),
    ADD COLUMN submitted_at            iso_ts,
    ADD COLUMN submitted_by_user_id    text REFERENCES users(id),
    ADD COLUMN approved_at             iso_ts,
    ADD COLUMN approved_by_user_id     text REFERENCES users(id),
    ADD COLUMN approval_comment        text,
    ADD COLUMN review_frequency_months smallint
        CONSTRAINT risks_review_frequency_months_check CHECK (review_frequency_months > 0),
    ADD COLUMN last_reviewed_at        iso_ts,
    ADD COLUMN review_reminded_for     iso_ts,
    ADD CONSTRAINT risks_approved_needs_who CHECK (approval_status NOT IN ('APPROVED', 'ACCEPTED')
        OR (approved_at IS NOT NULL AND approved_by_user_id IS NOT NULL));

-- One row per organisation; no row means the code defaults in api/domain/risk_methodology.py.
-- matrix_size is pinned to 5 for 1.4.0 and kept as a column so a later 3x3 is a CHECK change.
CREATE TABLE risk_methodologies (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE RESTRICT,
    matrix_size        smallint NOT NULL DEFAULT 5 CHECK (matrix_size = 5),
    appetite_max_score smallint NOT NULL DEFAULT 8 CHECK (appetite_max_score BETWEEN 1 AND 25),
    updated_by_user_id text REFERENCES users(id),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);

CREATE TABLE risk_scale_levels (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    axis       text NOT NULL CHECK (axis IN ('LIKELIHOOD', 'IMPACT')),
    level      smallint NOT NULL CHECK (level BETWEEN 1 AND 5),
    label      text NOT NULL,
    definition text,
    PRIMARY KEY (tenant_id, axis, level)
);

-- Coverage of 1..25 with no gap or overlap is checked by the API (a set-wide rule a row
-- CHECK cannot express); the row CHECKs keep each band sane on its own.
CREATE TABLE risk_bands (
    tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    band      text NOT NULL CHECK (band IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    min_score smallint NOT NULL,
    max_score smallint NOT NULL,
    colour    text NOT NULL CHECK (colour ~ '^#[0-9a-fA-F]{6}$'),
    PRIMARY KEY (tenant_id, band),
    CHECK (1 <= min_score AND min_score <= max_score AND max_score <= 25)
);

CREATE TABLE risk_treatment_actions (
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

-- Append-only reassessment snapshots: the scores, treatment and actions AS AT each review.
-- before_scores holds the scores the review replaced, so a timeline shows before -> after.
-- Person and user references are RESTRICT, never SET NULL: SET NULL is an UPDATE, which the
-- immutability trigger refuses, so it would make the person undeletable with an opaque error.
CREATE TABLE risk_reviews (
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

-- Append-only approval trail. seq orders events inside one second.
CREATE TABLE risk_approval_events (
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

CREATE INDEX ix_rta_open ON risk_treatment_actions (tenant_id, due_at)
    WHERE status IN ('PLANNED', 'IN_PROGRESS');
CREATE INDEX ix_rta_risk ON risk_treatment_actions (risk_id);
CREATE INDEX ix_risk_reviews_risk ON risk_reviews (risk_id, reviewed_at DESC, seq DESC);
CREATE INDEX ix_risk_approval_events_risk ON risk_approval_events (risk_id, seq);
CREATE INDEX ix_risks_approval ON risks (tenant_id, approval_status);

CREATE TRIGGER trg_risk_methodologies_updated BEFORE UPDATE ON risk_methodologies
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_risk_treatment_actions_updated BEFORE UPDATE ON risk_treatment_actions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: both cascade from risks (the M6 rule, see deny_update()).
CREATE TRIGGER trg_risk_reviews_immutable BEFORE UPDATE ON risk_reviews
    FOR EACH ROW EXECUTE FUNCTION deny_update();
CREATE TRIGGER trg_risk_approval_events_immutable BEFORE UPDATE ON risk_approval_events
    FOR EACH ROW EXECUTE FUNCTION deny_update();
-- ══ 1.4.0 #67 ══ Annual cybersecurity calendar (inside Tasks) ═════════════════════════════
-- Mirrors db/migrations/67-cyber-calendar.sql; change both together. RLS comes from the loop at
-- the end of this file. An activity is the plan ("quarterly VAPT"); its occurrences are the
-- dated instances, materialised per year by api/domain/compliance_calendar.ensure_year() so
-- each one carries its own status, notes and evidence. Overdue is derived, never stored (the
-- v_work_queue rule): due_date < today AND status IN ('PLANNED', 'IN_PROGRESS').
-- Recurrence reuses the tasks vocabulary (half-yearly = MONTHLY x 6); NULL frequency = one-off.
CREATE TABLE calendar_activities (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    title              text NOT NULL,
    description        text,
    activity_type      text NOT NULL,             -- lookup_values kind 'calendar_activity_type'
    department         text,                      -- lookup_values kind 'department'
    owner_person_id    text,
    start_date         iso_ts NOT NULL,
    end_date           iso_ts,
    frequency          text CHECK (frequency IN ('DAILY', 'WEEKLY', 'MONTHLY', 'QUARTERLY', 'YEARLY')),
    interval_count     integer CHECK (interval_count IS NULL OR interval_count > 0),
    task_id            text,
    control_id         text,
    status             text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
    created_by_user_id text REFERENCES users(id),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT ca_recurrence_shape CHECK ((frequency IS NULL) = (interval_count IS NULL)),
    CONSTRAINT ca_end_after_start CHECK (end_date IS NULL OR end_date >= start_date),
    FOREIGN KEY (owner_person_id, tenant_id) REFERENCES people (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (task_id, tenant_id)    REFERENCES tasks (id, tenant_id) ON DELETE SET NULL (task_id),
    FOREIGN KEY (control_id, tenant_id) REFERENCES controls (id, tenant_id) ON DELETE SET NULL (control_id)
);

-- UNIQUE (activity_id, due_date) is what makes ensure_year() idempotent. `rescheduled_from`
-- keeps the series date an occurrence was moved away from, so regenerating the year does not
-- put a second occurrence back on the date the user deliberately moved it off.
CREATE TABLE calendar_occurrences (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    activity_id          text NOT NULL,
    due_date             iso_ts NOT NULL,
    rescheduled_from     iso_ts,
    status               text NOT NULL DEFAULT 'PLANNED'
                             CHECK (status IN ('PLANNED', 'IN_PROGRESS', 'DONE', 'SKIPPED')),
    completed_at         iso_ts,
    completed_by_user_id text REFERENCES users(id),
    evidence_id          text,
    task_run_id          text,
    notes                text,
    due_soon_notified_at iso_ts,
    overdue_notified_at  iso_ts,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (activity_id, due_date),
    CONSTRAINT co_done_has_completed_at CHECK (status <> 'DONE' OR completed_at IS NOT NULL),
    FOREIGN KEY (activity_id, tenant_id) REFERENCES calendar_activities (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE SET NULL (evidence_id),
    FOREIGN KEY (task_run_id, tenant_id) REFERENCES task_runs (id, tenant_id) ON DELETE SET NULL (task_run_id)
);
CREATE INDEX ix_cal_occ_year ON calendar_occurrences (tenant_id, due_date);
CREATE INDEX ix_cal_act_type ON calendar_activities (tenant_id, activity_type);
CREATE TRIGGER trg_calendar_activities_updated BEFORE UPDATE ON calendar_activities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_calendar_occurrences_updated BEFORE UPDATE ON calendar_occurrences
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();


-- =====================================================================================
-- ══ 1.4.0 #36 ══ INTEGRATIONS: connectors, syncs, collected evidence, hosts
-- Mirrored in db/migrations/36-integrations.sql. If you change one, change the other.
-- Collected-evidence provenance is the evidence_sources side table, never a new evidence
-- column: v_evidence_freshness is an `e.*` view checked at boot (_STAR_VIEWS in api/main.py).
-- RLS policies come from the loop at the end of this file; FORCE is set here.
-- =====================================================================================

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE connectors (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_type         text NOT NULL,
    name                   text NOT NULL CHECK (length(btrim(name)) > 0),
    mode                   text NOT NULL DEFAULT 'EXTERNAL' CHECK (mode IN ('BUNDLED', 'EXTERNAL')),
    base_url               text CHECK (base_url ~* '^https?://'),
    config                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    credentials_ciphertext text,
    credentials_key_id     text,
    credentials_hint       text,
    status                 text NOT NULL DEFAULT 'DRAFT'
                           CHECK (status IN ('DRAFT', 'ACTIVE', 'DISABLED', 'ERROR', 'DISCONNECTED')),
    auto_sync              boolean NOT NULL DEFAULT true,
    sync_interval_minutes  integer NOT NULL DEFAULT 1440 CHECK (sync_interval_minutes >= 15),
    next_sync_at           iso_ts,
    last_sync_at           iso_ts,
    last_success_at        iso_ts,
    last_error_at          iso_ts,
    last_error             text,
    consecutive_failures   integer NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    created_by_user_id     text REFERENCES users(id) ON DELETE SET NULL,
    disconnected_at        iso_ts,
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    updated_at             iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, connector_type, name),
    CONSTRAINT connectors_disconnected_no_secret
        CHECK (status <> 'DISCONNECTED' OR credentials_ciphertext IS NULL),
    CONSTRAINT connectors_secret_has_key
        CHECK (credentials_ciphertext IS NULL OR credentials_key_id IS NOT NULL)
);

CREATE TABLE connector_syncs (
    id               text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_id     text NOT NULL,
    trigger          text NOT NULL CHECK (trigger IN ('SCHEDULED', 'MANUAL', 'TEST')),
    status           text NOT NULL DEFAULT 'RUNNING'
                     CHECK (status IN ('RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED')),
    started_at       iso_ts NOT NULL DEFAULT now_iso(),
    finished_at      iso_ts,
    lease_until      iso_ts,
    actor_user_id    text REFERENCES users(id) ON DELETE SET NULL,
    objects_seen     integer NOT NULL DEFAULT 0,
    objects_changed  integer NOT NULL DEFAULT 0,
    evidence_created integer NOT NULL DEFAULT 0,
    evidence_updated integer NOT NULL DEFAULT 0,
    hosts_upserted   integer NOT NULL DEFAULT 0,
    error_count      integer NOT NULL DEFAULT 0,
    summary          text,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE connector_sync_errors (
    id           text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id    text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_id text NOT NULL,
    sync_id      text,
    occurred_at  iso_ts NOT NULL DEFAULT now_iso(),
    kind         text NOT NULL CHECK (kind IN ('AUTH', 'NETWORK', 'TLS', 'TIMEOUT', 'RATE_LIMIT',
                                               'HTTP', 'PARSE', 'CONFIG', 'INTERNAL')),
    http_status  integer,
    endpoint     text,                       -- a path only, never a URL with a secret in it
    message      text NOT NULL,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (sync_id, tenant_id) REFERENCES connector_syncs (id, tenant_id) ON DELETE SET NULL (sync_id)
);

CREATE TABLE connector_objects (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_id    text NOT NULL,
    object_type     text NOT NULL,
    external_id     text NOT NULL,
    display_name    text,
    payload         jsonb NOT NULL,
    content_sha256  text NOT NULL,
    first_seen_at   iso_ts NOT NULL DEFAULT now_iso(),
    last_seen_at    iso_ts NOT NULL DEFAULT now_iso(),
    last_changed_at iso_ts NOT NULL DEFAULT now_iso(),
    gone_at         iso_ts,
    UNIQUE (id, tenant_id),
    UNIQUE (connector_id, object_type, external_id),
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE evidence_sources (
    evidence_id        text PRIMARY KEY,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    source_type        text NOT NULL CHECK (source_type IN ('CONNECTOR', 'REPORT_IMPORT')),
    connector_id       text,
    connector_type     text NOT NULL,
    source_label       text NOT NULL,        -- the connector's name when collected
    evidence_key       text,
    source_ref         text,                 -- API path, object id or file name
    first_collected_at iso_ts NOT NULL,
    last_collected_at  iso_ts NOT NULL,
    UNIQUE (evidence_id, tenant_id),
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE SET NULL (connector_id)
);

-- Append-only (deny_update below). The connector/sync SET NULL actions are therefore refused
-- while a snapshot exists, which is the point: a connector that produced evidence can only be
-- disconnected, never hard-deleted (the router answers 409 before it gets this far).
CREATE TABLE connector_evidence_snapshots (
    id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    evidence_id    text NOT NULL,
    connector_id   text,
    sync_id        text,
    collected_at   iso_ts NOT NULL,
    file_id        text NOT NULL,
    content_sha256 text NOT NULL,
    summary        jsonb,
    UNIQUE (id, tenant_id),
    FOREIGN KEY (evidence_id, tenant_id) REFERENCES evidence (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (file_id, tenant_id) REFERENCES files (id, tenant_id) ON DELETE RESTRICT,
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE SET NULL (connector_id),
    FOREIGN KEY (sync_id, tenant_id) REFERENCES connector_syncs (id, tenant_id) ON DELETE SET NULL (sync_id)
);

CREATE TABLE integration_hosts (
    id            text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id     text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_id  text NOT NULL,
    source_type   text NOT NULL,
    external_id   text NOT NULL,
    host_kind     text NOT NULL DEFAULT 'SERVER'
                  CHECK (host_kind IN ('SERVER', 'WORKSTATION', 'NETWORK_DEVICE', 'CONTAINER_HOST', 'OTHER')),
    hostname      text,
    ip_addresses  text[] NOT NULL DEFAULT '{}',
    os_name       text,
    os_version    text,
    platform      text,
    agent_name    text,
    agent_version text,
    status        text NOT NULL DEFAULT 'NEVER_SEEN'
                  CHECK (status IN ('ONLINE', 'OFFLINE', 'NEVER_SEEN', 'REMOVED')),
    first_seen_at iso_ts,
    last_seen_at  iso_ts,
    asset_id      text,
    created_at    iso_ts NOT NULL DEFAULT now_iso(),
    updated_at    iso_ts NOT NULL DEFAULT now_iso(),
    -- [1.6.0 #97 columns]
    -- [1.6.0 #97] a person's Server / Workstation tag; every sync rewrites host_kind, never this.
    host_kind_override text
                  CHECK (host_kind_override IS NULL OR host_kind_override IN
                         ('SERVER', 'WORKSTATION', 'NETWORK_DEVICE', 'CONTAINER_HOST', 'OTHER')),
    UNIQUE (id, tenant_id),
    UNIQUE (connector_id, external_id),
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id, tenant_id) REFERENCES assets (id, tenant_id) ON DELETE SET NULL (asset_id)
);

CREATE TABLE host_check_results (
    id              text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id       text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    host_id         text NOT NULL,
    check_key       text NOT NULL,
    check_name      text NOT NULL,
    category        text NOT NULL DEFAULT 'OTHER'
                    CHECK (category IN ('CIS', 'PATCH', 'AV', 'USERS', 'FIM', 'PORTS', 'LOGINS',
                                        'MONITORING', 'OTHER')),
    result          text NOT NULL CHECK (result IN ('PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE')),
    detail          jsonb,
    checked_at      iso_ts NOT NULL,
    first_failed_at iso_ts,
    UNIQUE (id, tenant_id),
    UNIQUE (host_id, check_key),
    FOREIGN KEY (host_id, tenant_id) REFERENCES integration_hosts (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

-- ERROR is included: a connector backing off after repeated failures still retries.
CREATE INDEX ix_connectors_due ON connectors (tenant_id, next_sync_at)
    WHERE status IN ('ACTIVE', 'ERROR') AND auto_sync;
-- The lease: at most one RUNNING sync (or test) per connector, enforced by the database.
CREATE UNIQUE INDEX uq_connector_sync_running ON connector_syncs (connector_id)
    WHERE status = 'RUNNING';
CREATE INDEX ix_connector_syncs_recent ON connector_syncs (connector_id, started_at DESC);
CREATE INDEX ix_connector_syncs_lease ON connector_syncs (tenant_id, lease_until)
    WHERE status = 'RUNNING';
CREATE INDEX ix_connector_sync_errors_recent
    ON connector_sync_errors (connector_id, occurred_at DESC);
CREATE INDEX ix_connector_objects_type ON connector_objects (tenant_id, object_type);
CREATE UNIQUE INDEX uq_evidence_source_key ON evidence_sources (connector_id, evidence_key)
    WHERE connector_id IS NOT NULL;
CREATE INDEX ix_evidence_sources_tenant ON evidence_sources (tenant_id, source_type);
CREATE INDEX ix_connector_snapshots_evidence
    ON connector_evidence_snapshots (evidence_id, collected_at DESC);
CREATE INDEX ix_integration_hosts_hostname ON integration_hosts (tenant_id, hostname);
CREATE INDEX ix_integration_hosts_ips ON integration_hosts USING gin (ip_addresses);
CREATE INDEX ix_host_checks_key ON host_check_results (tenant_id, check_key, result);

-- ── triggers ────────────────────────────────────────────────────────────────────────────

CREATE TRIGGER trg_connectors_updated BEFORE UPDATE ON connectors
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_integration_hosts_updated BEFORE UPDATE ON integration_hosts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_connector_snapshots_immutable BEFORE UPDATE ON connector_evidence_snapshots
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['connectors', 'connector_syncs', 'connector_sync_errors',
      'connector_objects', 'evidence_sources', 'connector_evidence_snapshots',
      'integration_hosts', 'host_check_results']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- =====================================================================================
-- ══ 1.4.0 #69 ══ VULNERABILITY MANAGEMENT: register, scans, imports, SLA, GRC links
-- Mirrored in db/migrations/69-vulnerability-management.sql. If you change one, change the
-- other. Sits after #36 (it references connectors and integration_hosts) and before the
-- VIEWS and the final RLS loop. No column is added to findings or evidence (both are bases
-- of `*` views checked at boot); the links are side tables. RLS policies come from the loop
-- at the end of this file; FORCE is set here.
-- =====================================================================================

-- Report-import and bundled-scan evidence is source-tagged like connector evidence (#36).
ALTER TABLE evidence_sources DROP CONSTRAINT evidence_sources_source_type_check;
ALTER TABLE evidence_sources ADD CONSTRAINT evidence_sources_source_type_check
    CHECK (source_type IN ('CONNECTOR', 'REPORT_IMPORT', 'BUNDLED_VAPT'));

-- ── tables ──────────────────────────────────────────────────────────────────────────────

-- One row per (organisation, severity) that overrides the built-in default (CRITICAL 15,
-- HIGH 30, MEDIUM 90, LOW 180 days, INFO none; api/domain/vulnerabilities.DEFAULT_SLA_DAYS).
-- days NULL = "no SLA for this severity", which is how an org switches a default off.
CREATE TABLE vuln_sla_policies (
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    severity           text NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    days               integer CHECK (days IS NULL OR days BETWEEN 1 AND 3650),
    updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (tenant_id, severity)
);

-- The scan allow-list. A bundled scan may only touch a target an approver put here and
-- confirmed they are authorised to scan; the runner enforces its own deny-list on top.
CREATE TABLE vuln_scan_targets (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name                text NOT NULL CHECK (length(btrim(name)) > 0),
    kind                text NOT NULL CHECK (kind IN ('HOST', 'CIDR', 'URL', 'IMAGE')),
    value               text NOT NULL CHECK (length(btrim(value)) > 0),
    asset_id            text,
    enabled             boolean NOT NULL DEFAULT true,
    approved_by_user_id text NOT NULL REFERENCES users(id),
    approved_at         iso_ts NOT NULL,
    notes               text,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    -- [1.6.0 #95 columns] where the target sits; NULL = inferred from the IP (RFC 1918 etc. ->
    -- INTERNAL, anything else -> INTERNET). Set it for NAT'd public services scanned from inside.
    exposure            text CHECK (exposure IS NULL OR exposure IN ('INTERNET', 'DMZ', 'INTERNAL')),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, kind, value),
    CONSTRAINT vst_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE SET NULL (asset_id)
);

CREATE TABLE vuln_scan_schedules (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name               text NOT NULL CHECK (length(btrim(name)) > 0),
    profile            text NOT NULL CHECK (profile IN ('PORTS', 'TLS_WEB', 'FULL', 'CONTAINER_IMAGE', 'CUSTOM')),
    -- [1.6.0 #93 profile + scope] CUSTOM added above; the selection a CUSTOM schedule queues.
    scope              jsonb,
    CONSTRAINT vsched_custom_has_scope CHECK (profile <> 'CUSTOM' OR scope IS NOT NULL),
    frequency          text NOT NULL CHECK (frequency IN ('WEEKLY', 'MONTHLY', 'QUARTERLY')),
    next_run_at        iso_ts NOT NULL,
    last_run_at        iso_ts,
    enabled            boolean NOT NULL DEFAULT true,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id)
);

CREATE TABLE vuln_schedule_targets (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    schedule_id text NOT NULL,
    target_id   text NOT NULL,
    PRIMARY KEY (schedule_id, target_id),
    CONSTRAINT vsct_schedule_fk FOREIGN KEY (schedule_id, tenant_id)
        REFERENCES vuln_scan_schedules (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vsct_target_fk FOREIGN KEY (target_id, tenant_id)
        REFERENCES vuln_scan_targets (id, tenant_id) ON DELETE CASCADE
);

-- A bundled scan, an imported report or a connector pull. external_scan_id is the file's
-- sha256 for an import (so the same file twice is one scan) or the vendor's scan id.
-- scope_key + covered_hosts define "the same scope" for the re-scan auto-close rule.
CREATE TABLE vuln_scans (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name               text NOT NULL,
    source             text NOT NULL CHECK (source IN (
                           'BUNDLED_VAPT', 'IMPORT_NESSUS', 'IMPORT_OPENVAS', 'IMPORT_BURP',
                           'IMPORT_NMAP', 'IMPORT_NUCLEI', 'IMPORT_NAABU', 'IMPORT_TRIVY',
                           'IMPORT_SARIF', 'IMPORT_CSV', 'IMPORT_JSON',
                           'NESSUS_API', 'OPENVAS_API', 'FLEET')),
    profile            text CHECK (profile IS NULL OR profile IN ('PORTS', 'TLS_WEB', 'FULL', 'CONTAINER_IMAGE', 'CUSTOM')),
    -- [1.6.0 #93 profile + scope] CUSTOM added above. scope: the selection as submitted, plus
    -- the index version and resolved template count the scanner reported. scope_digest:
    -- sha256 of the canonical selection; scope_key is vapt:CUSTOM:<its first 16 hex>.
    scope              jsonb,
    scope_digest       text,
    CONSTRAINT vscan_custom_has_scope
        CHECK (profile <> 'CUSTOM' OR (scope IS NOT NULL AND scope_digest IS NOT NULL)),
    connector_id       text,
    schedule_id        text,
    status             text NOT NULL DEFAULT 'QUEUED'
                       CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')),
    progress_pct       smallint CHECK (progress_pct IS NULL OR progress_pct BETWEEN 0 AND 100),
    runner_job_id      text,
    external_scan_id   text,
    scope_key          text,
    covered_hosts      text[] NOT NULL DEFAULT '{}',
    scan_date          iso_ts NOT NULL,
    started_at         iso_ts,
    finished_at        iso_ts,
    report_evidence_id text,
    source_file_id     text,
    tool_versions      jsonb NOT NULL DEFAULT '{}'::jsonb,
    counts             jsonb NOT NULL DEFAULT '{}'::jsonb,
    error              text,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT vscan_connector_fk FOREIGN KEY (connector_id, tenant_id)
        REFERENCES connectors (id, tenant_id) ON DELETE SET NULL (connector_id),
    CONSTRAINT vscan_schedule_fk FOREIGN KEY (schedule_id, tenant_id)
        REFERENCES vuln_scan_schedules (id, tenant_id) ON DELETE SET NULL (schedule_id),
    CONSTRAINT vscan_report_fk FOREIGN KEY (report_evidence_id, tenant_id)
        REFERENCES evidence (id, tenant_id) ON DELETE SET NULL (report_evidence_id),
    CONSTRAINT vscan_file_fk FOREIGN KEY (source_file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

CREATE TABLE vuln_scan_scope (
    tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    scan_id   text NOT NULL,
    target_id text NOT NULL,
    PRIMARY KEY (scan_id, target_id),
    CONSTRAINT vss_scan_fk FOREIGN KEY (scan_id, tenant_id)
        REFERENCES vuln_scans (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vss_target_fk FOREIGN KEY (target_id, tenant_id)
        REFERENCES vuln_scan_targets (id, tenant_id) ON DELETE CASCADE
);

-- The register: one row per distinct finding (fingerprint), however many scans saw it.
CREATE TABLE vulnerabilities (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    fingerprint         text NOT NULL,
    title               text NOT NULL,
    rule_source         text NOT NULL,
    rule_id             text,
    cve_ids             text[] NOT NULL DEFAULT '{}',
    severity            text NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    cvss_score          numeric(3,1) CHECK (cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10),
    cvss_vector         text,
    description         text,
    remediation         text,
    host                text,
    ip_address          text,
    port                integer CHECK (port IS NULL OR port BETWEEN 0 AND 65535),
    protocol            text,
    url                 text,
    asset_id            text,
    integration_host_id text,
    owner_person_id     text,
    sla_due_at          iso_ts,
    sla_overridden      boolean NOT NULL DEFAULT false,
    status              text NOT NULL DEFAULT 'OPEN'
                        CHECK (status IN ('OPEN', 'IN_PROGRESS', 'FIXED_PENDING_RETEST', 'CLOSED',
                                          'RISK_ACCEPTED', 'FALSE_POSITIVE')),
    first_seen_at       iso_ts NOT NULL,
    last_seen_at        iso_ts NOT NULL,
    last_scan_id        text,
    times_seen          integer NOT NULL DEFAULT 1 CHECK (times_seen >= 0),
    reopened_count      integer NOT NULL DEFAULT 0 CHECK (reopened_count >= 0),
    closed_at           iso_ts,
    closed_reason       text,
    closed_by_user_id   text REFERENCES users(id) ON DELETE SET NULL,
    accepted_until      iso_ts,
    accept_reason       text,
    accepted_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    decision_note       text,                    -- why it was marked a false positive
    notes               text,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    -- [1.6.0 #95 columns] `severity` above is the EFFECTIVE grade (what SLA, dashboards, control
    -- tests, findings and exports read); scanner_severity is the scanner's own, never changed by a
    -- rule or a person. severity_rule_id's FK (vuln_sev_rule_fk) is added in the 1.6.0 #95 section.
    scanner_severity    text NOT NULL CHECK (scanner_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    severity_source     text NOT NULL DEFAULT 'SCANNER' CHECK (severity_source IN ('SCANNER', 'RULE', 'MANUAL')),
    severity_rule_id    text,
    severity_reason     text,
    severity_adjusted_at iso_ts,
    rule_tags           text[] NOT NULL DEFAULT '{}',    -- Nuclei info.tags
    CONSTRAINT vuln_manual_has_reason CHECK (severity_source <> 'MANUAL' OR severity_reason IS NOT NULL),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, fingerprint),
    CONSTRAINT vuln_accepted_has_terms
        CHECK (status <> 'RISK_ACCEPTED' OR (accepted_until IS NOT NULL AND accept_reason IS NOT NULL)),
    CONSTRAINT vuln_closed_has_when CHECK (status <> 'CLOSED' OR closed_at IS NOT NULL),
    CONSTRAINT vuln_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE SET NULL (asset_id),
    CONSTRAINT vuln_host_fk FOREIGN KEY (integration_host_id, tenant_id)
        REFERENCES integration_hosts (id, tenant_id) ON DELETE SET NULL (integration_host_id),
    CONSTRAINT vuln_last_scan_fk FOREIGN KEY (last_scan_id, tenant_id)
        REFERENCES vuln_scans (id, tenant_id) ON DELETE SET NULL (last_scan_id),
    CONSTRAINT vuln_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE RESTRICT
);

-- One sighting per (vulnerability, scan): the "times seen" history and what each scan said.
CREATE TABLE vulnerability_occurrences (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    scan_id          text NOT NULL,
    seen_at          iso_ts NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    cvss_score       numeric(3,1) CHECK (cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10),
    raw_excerpt      text CHECK (raw_excerpt IS NULL OR length(raw_excerpt) <= 4096),
    -- [1.6.0 #95 columns] the grade that applied at this scan (scan evidence); `severity` above
    -- stays the scanner's. NULL on sightings recorded before 1.6.0.
    adjusted_severity text CHECK (adjusted_severity IS NULL OR adjusted_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    severity_rule_id text,
    severity_reason  text,
    PRIMARY KEY (vulnerability_id, scan_id),
    CONSTRAINT vocc_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vocc_scan_fk FOREIGN KEY (scan_id, tenant_id)
        REFERENCES vuln_scans (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE vulnerability_controls (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    control_id       text NOT NULL,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (vulnerability_id, control_id),
    CONSTRAINT vctl_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vctl_control_fk FOREIGN KEY (control_id, tenant_id)
        REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

-- A side table, never a column on findings: v_assessment_findings is an `f.*` view checked
-- at boot (_STAR_VIEWS in api/main.py).
CREATE TABLE vulnerability_findings (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    finding_id       text NOT NULL,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (vulnerability_id, finding_id),
    CONSTRAINT vfnd_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vfnd_finding_fk FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE vulnerability_risks (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    risk_id          text NOT NULL,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (vulnerability_id, risk_id),
    CONSTRAINT vrsk_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vrsk_risk_fk FOREIGN KEY (risk_id, tenant_id)
        REFERENCES risks (id, tenant_id) ON DELETE CASCADE
);

-- Remediation tickets: ordinary Tasks, so they land on the owner's task list and calendar.
CREATE TABLE vulnerability_tasks (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    task_id          text NOT NULL,
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (vulnerability_id, task_id),
    CONSTRAINT vtsk_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vtsk_task_fk FOREIGN KEY (task_id, tenant_id)
        REFERENCES tasks (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE vulnerability_evidence (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    evidence_id      text NOT NULL,
    kind             text NOT NULL DEFAULT 'OTHER' CHECK (kind IN ('RETEST', 'REPORT', 'OTHER')),
    created_at       iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (vulnerability_id, evidence_id),
    CONSTRAINT vev_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT vev_evidence_fk FOREIGN KEY (evidence_id, tenant_id)
        REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);

-- One row per (vulnerability, SLA due date, alert kind) already raised by the daily
-- sla_watch job. Keyed by the due date, so a changed SLA starts a fresh cycle.
CREATE TABLE vulnerability_sla_marks (
    tenant_id        text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    vulnerability_id text NOT NULL,
    sla_due_at       iso_ts NOT NULL,
    kind             text NOT NULL CHECK (kind IN ('DUE_SOON', 'BREACHED')),
    notified_at      iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (vulnerability_id, sla_due_at, kind),
    CONSTRAINT vslam_vuln_fk FOREIGN KEY (vulnerability_id, tenant_id)
        REFERENCES vulnerabilities (id, tenant_id) ON DELETE CASCADE
);

-- ── indexes ─────────────────────────────────────────────────────────────────────────────

CREATE INDEX ix_vuln_open ON vulnerabilities (tenant_id, severity, sla_due_at)
    WHERE status IN ('OPEN', 'IN_PROGRESS', 'FIXED_PENDING_RETEST');
CREATE INDEX ix_vuln_asset ON vulnerabilities (tenant_id, asset_id);
CREATE INDEX ix_vuln_host ON vulnerabilities (tenant_id, host);
CREATE INDEX ix_vuln_cves ON vulnerabilities USING gin (cve_ids);
CREATE INDEX ix_vuln_accepted ON vulnerabilities (tenant_id, accepted_until)
    WHERE status = 'RISK_ACCEPTED';
CREATE UNIQUE INDEX uq_vuln_scan_external ON vuln_scans (tenant_id, source, external_scan_id)
    WHERE external_scan_id IS NOT NULL;
CREATE INDEX ix_vuln_scans_recent ON vuln_scans (tenant_id, scan_date DESC);
CREATE INDEX ix_vuln_scans_active ON vuln_scans (tenant_id, status)
    WHERE status IN ('QUEUED', 'RUNNING');
CREATE INDEX ix_vuln_schedules_due ON vuln_scan_schedules (tenant_id, next_run_at) WHERE enabled;
CREATE INDEX ix_vuln_occ_scan ON vulnerability_occurrences (scan_id);
CREATE INDEX ix_vuln_controls_control ON vulnerability_controls (control_id);
CREATE INDEX ix_vuln_findings_finding ON vulnerability_findings (finding_id);
CREATE INDEX ix_vuln_risks_risk ON vulnerability_risks (risk_id);
CREATE INDEX ix_vuln_tasks_task ON vulnerability_tasks (task_id);
CREATE INDEX ix_vuln_evidence_evidence ON vulnerability_evidence (evidence_id);

-- ── triggers ────────────────────────────────────────────────────────────────────────────

CREATE TRIGGER trg_vuln_scan_targets_updated BEFORE UPDATE ON vuln_scan_targets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_vuln_scan_schedules_updated BEFORE UPDATE ON vuln_scan_schedules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_vuln_scans_updated BEFORE UPDATE ON vuln_scans
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_vulnerabilities_updated BEFORE UPDATE ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['vuln_sla_policies', 'vuln_scan_targets', 'vuln_scan_schedules', 'vuln_schedule_targets',
      'vuln_scans', 'vuln_scan_scope', 'vulnerabilities', 'vulnerability_occurrences',
      'vulnerability_controls', 'vulnerability_findings', 'vulnerability_risks', 'vulnerability_tasks',
      'vulnerability_evidence', 'vulnerability_sla_marks']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;
-- ══ 1.4.0 #56 ══ BUNDLED FLEET + OFFLINE AUDITRAIL-AGENT: enrolment packages
-- Mirrored in db/migrations/56-fleet-agent.sql (with the files.purpose CHECK above). If you
-- change one, change the other. Hosts, checks and evidence reuse #36's tables. Only sha256 of a
-- download token is stored; the public route binds the tenant from the URL and looks the hash
-- up under RLS, so no SECURITY DEFINER function is needed. RLS policy from the loop at the end
-- of this file; FORCE is set here.
-- =====================================================================================

CREATE TABLE agent_enrollments (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    connector_id        text NOT NULL,
    label               text NOT NULL CHECK (length(btrim(label)) > 0),
    package_os          text NOT NULL CHECK (package_os IN ('DEB', 'RPM', 'MSI', 'PKG')),
    lan_host            text,
    status              text NOT NULL DEFAULT 'BUILDING'
                        CHECK (status IN ('BUILDING', 'READY', 'FAILED', 'REVOKED', 'EXPIRED')),
    package_file_id     text,
    package_sha256      text,
    orbit_version       text,
    osquery_version     text,
    build_error         text,
    install_spki_sha256 text,                -- curl --pinnedpubkey of AGENT_PUBLIC_URL's TLS key
    install_cert_sha256 text,                -- the same certificate's SHA-256, for PowerShell
    download_token_hash text UNIQUE,
    download_expires_at iso_ts,
    max_downloads       integer NOT NULL DEFAULT 10 CHECK (max_downloads > 0),
    download_count      integer NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    last_downloaded_at  iso_ts,
    last_download_ip    inet,
    created_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    revoked_at          iso_ts,
    -- [1.6.0 #96 columns]
    transport           text NOT NULL DEFAULT 'AGENT_PORT'        -- [1.6.0 #96]
                        CHECK (transport IN ('MAIN_SITE', 'AGENT_PORT')),   -- [1.6.0 #96]
    fleet_url           text,                                    -- [1.6.0 #96] the URL baked in
    ca_mode             text NOT NULL DEFAULT 'INTERNAL'          -- [1.6.0 #96]
                        CHECK (ca_mode IN ('INTERNAL', 'SYSTEM', 'CUSTOM')),  -- [1.6.0 #96]
    ca_sha256           text,                                    -- [1.6.0 #96] NULL for SYSTEM
    UNIQUE (id, tenant_id),
    CONSTRAINT agent_enrollments_ready_has_package
        CHECK (status <> 'READY' OR (package_file_id IS NOT NULL AND package_sha256 IS NOT NULL)),
    CONSTRAINT agent_enrollments_revoked_has_time
        CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
    CONSTRAINT agent_enrollments_connector_fk FOREIGN KEY (connector_id, tenant_id)
        REFERENCES connectors (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT agent_enrollments_file_fk FOREIGN KEY (package_file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

CREATE INDEX ix_agent_enrollments_recent ON agent_enrollments (tenant_id, created_at DESC);
CREATE INDEX ix_agent_enrollments_connector ON agent_enrollments (connector_id);

CREATE TRIGGER trg_agent_enrollments_updated BEFORE UPDATE ON agent_enrollments
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads this table.
ALTER TABLE agent_enrollments FORCE ROW LEVEL SECURITY;


-- =====================================================================================
-- ══ 1.4.0 #37 ══ AUTOMATED CONTROL TESTS + DRIFT ALERTS
-- Mirrored in db/migrations/37-control-tests.sql. If you change one, change the other. The
-- catalogue of tests is code (api/control_tests/catalog/*.py); these tables hold each
-- organisation's copy of it, the append-only run history, exceptions and the finding links.
-- No column is added to findings (v_assessment_findings is an `f.*` view checked at boot):
-- control_test_findings is the link. RLS policies come from the loop at the end of this file;
-- FORCE is set here.
-- =====================================================================================

-- One row per (organisation, catalogue test), created lazily by ensure_catalog(). parameters
-- holds the organisation's overrides of the catalogue's thresholds (e.g. {"min_pct": 95}).
CREATE TABLE control_tests (
    id                   text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id            text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_key             text NOT NULL CHECK (test_key ~ '^[a-z0-9_]+(\.[a-z0-9_]+)+$'),
    name                 text NOT NULL CHECK (length(btrim(name)) > 0),
    description          text,
    source_type          text NOT NULL,
    enabled              boolean NOT NULL DEFAULT true,
    interval_minutes     integer NOT NULL DEFAULT 1440 CHECK (interval_minutes >= 60),
    owner_person_id      text,
    auto_create_finding  boolean NOT NULL DEFAULT true,
    finding_due_days     integer NOT NULL DEFAULT 30 CHECK (finding_due_days > 0),
    count_error_as_drift boolean NOT NULL DEFAULT false,
    parameters           jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_result          text CHECK (last_result IN ('PASS', 'FAIL', 'ERROR', 'SKIP')),
    last_run_at          iso_ts,
    last_pass_at         iso_ts,
    last_fail_at         iso_ts,
    last_drift_at        iso_ts,
    next_run_at          iso_ts,
    created_at           iso_ts NOT NULL DEFAULT now_iso(),
    updated_at           iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, test_key),
    CONSTRAINT control_tests_owner_fk FOREIGN KEY (owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (owner_person_id)
);

CREATE TABLE control_test_controls (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id    text NOT NULL,
    control_id text NOT NULL,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (test_id, control_id),
    CONSTRAINT ctc_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctc_control_fk FOREIGN KEY (control_id, tenant_id)
        REFERENCES controls (id, tenant_id) ON DELETE CASCADE
);

-- A time-boxed "we know, it is accepted" for a failing test. Revoked, never deleted: the runs
-- it suppressed point at it. The API caps expiry at 90 days; the CHECK is the backstop (91 days,
-- because the API stores the end of the chosen day).
CREATE TABLE control_test_exceptions (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id            text NOT NULL,
    reason             text NOT NULL CHECK (length(btrim(reason)) > 0),
    expires_at         iso_ts NOT NULL,
    created_by_user_id text NOT NULL REFERENCES users(id),
    revoked_at         iso_ts,
    revoked_by_user_id text REFERENCES users(id),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT cte_expires_after_created CHECK (expires_at > created_at),
    CONSTRAINT cte_at_most_90_days
        CHECK (expires_at::timestamptz <= created_at::timestamptz + interval '91 days'),
    CONSTRAINT cte_revoked_has_who CHECK (revoked_at IS NULL OR revoked_by_user_id IS NOT NULL),
    CONSTRAINT cte_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE
);

-- Append-only (deny_update below). The exception FK is NO ACTION, not SET NULL: SET NULL is an
-- UPDATE the trigger refuses, and exceptions are revoked rather than deleted, so the only
-- delete that reaches them is the test's own cascade, which removes these runs in the same
-- statement. failing_refs: [{kind: connector_object|host|vulnerability|evidence, id, label}].
CREATE TABLE control_test_runs (
    id                         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id                    text NOT NULL,
    triggered_by               text NOT NULL CHECK (triggered_by IN ('SCHEDULED', 'MANUAL')),
    started_at                 iso_ts NOT NULL,
    finished_at                iso_ts,
    result                     text NOT NULL CHECK (result IN ('PASS', 'FAIL', 'ERROR', 'SKIP')),
    previous_result            text CHECK (previous_result IN ('PASS', 'FAIL', 'ERROR', 'SKIP')),
    is_drift                   boolean NOT NULL DEFAULT false,
    summary                    text NOT NULL,
    details                    jsonb,
    failing_refs               jsonb NOT NULL DEFAULT '[]'::jsonb,
    source_connector_ids       text[] NOT NULL DEFAULT '{}',
    suppressed_by_exception_id text,
    seq                        bigserial NOT NULL,
    UNIQUE (id, tenant_id),
    CONSTRAINT ctr_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctr_exception_fk FOREIGN KEY (suppressed_by_exception_id, tenant_id)
        REFERENCES control_test_exceptions (id, tenant_id)
);

-- Which finding a failing test opened. resolved_at = the test passed again; the finding itself
-- stays open for a human to close (CAPA effectiveness check). uq_ctf_open: one open link per test.
CREATE TABLE control_test_findings (
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    test_id             text NOT NULL,
    finding_id          text NOT NULL,
    opened_at           iso_ts NOT NULL,
    last_failing_run_id text,
    resolved_at         iso_ts,
    PRIMARY KEY (test_id, finding_id),
    CONSTRAINT ctf_test_fk FOREIGN KEY (test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctf_finding_fk FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctf_run_fk FOREIGN KEY (last_failing_run_id, tenant_id)
        REFERENCES control_test_runs (id, tenant_id) ON DELETE SET NULL (last_failing_run_id)
);

CREATE INDEX ix_control_tests_due ON control_tests (tenant_id, next_run_at) WHERE enabled;
CREATE INDEX ix_ctc_control ON control_test_controls (control_id);
CREATE INDEX ix_cte_test ON control_test_exceptions (test_id, expires_at);
CREATE INDEX ix_ctr_test ON control_test_runs (test_id, started_at DESC, seq DESC);
CREATE INDEX ix_ctr_drift ON control_test_runs (tenant_id, started_at DESC) WHERE is_drift;
CREATE UNIQUE INDEX uq_ctf_open ON control_test_findings (test_id) WHERE resolved_at IS NULL;
CREATE INDEX ix_ctf_finding ON control_test_findings (finding_id);

CREATE TRIGGER trg_control_tests_updated BEFORE UPDATE ON control_tests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: runs cascade from their test (the M6 rule, see deny_update()).
CREATE TRIGGER trg_control_test_runs_immutable BEFORE UPDATE ON control_test_runs
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['control_tests', 'control_test_controls', 'control_test_exceptions',
      'control_test_runs', 'control_test_findings']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- ══ 1.5.0 #34 ══ (reserved)
-- =====================================================================================
-- ══ 1.5.0 #34 ══ PRIVACY REGISTERS: RoPA, DPIA / TIA, DATA-SUBJECT RIGHTS REQUESTS
-- Mirrored in db/migrations/34-privacy-ropa-dpia-dsr.sql. If you change one, change the other.
-- GDPR and India's DPDP Act, side by side (regime GDPR / DPDP / BOTH). The DPIA question catalogue
-- is code (api/domain/privacy_catalog.py); answers snapshot its wording. No column is added to
-- evidence, people or findings (star views checked at boot): dpia_evidence, dpia_findings and
-- rights_request_evidence are the links. The three privacy branches of v_work_queue are in the
-- VIEWS block below. RLS policies come from the loop at the end of this file; FORCE is set here.
-- =====================================================================================

-- One row per (organisation, regime). The API creates missing rows lazily with the defaults
-- (GDPR 30 days + up to 60 extension, DPDP 90 days, no extension, reminder 7 days before).
-- Changing a policy never rewrites the due date of a request already logged.
CREATE TABLE privacy_deadline_policies (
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
CREATE TABLE processing_activities (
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

CREATE TABLE processing_activity_data_items (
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

CREATE TABLE processing_activity_third_parties (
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
CREATE TABLE dpias (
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
CREATE TABLE dpia_answers (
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

CREATE TABLE dpia_evidence (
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

CREATE TABLE dpia_risks (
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
CREATE TABLE dpia_findings (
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
CREATE TABLE rights_requests (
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
CREATE TABLE rights_request_events (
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

CREATE TABLE rights_request_evidence (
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
CREATE TABLE rights_request_deadline_marks (
    tenant_id      text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    request_id     text NOT NULL,
    due_on         iso_ts NOT NULL,
    threshold_days smallint NOT NULL CHECK (threshold_days BETWEEN -1 AND 60),
    notified_at    iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (request_id, due_on, threshold_days),
    CONSTRAINT rrdm_req_fk FOREIGN KEY (request_id, tenant_id)
        REFERENCES rights_requests (id, tenant_id) ON DELETE CASCADE
);

CREATE INDEX ix_pa_tenant_status ON processing_activities (tenant_id, status);
CREATE INDEX ix_pa_review ON processing_activities (tenant_id, next_review_at)
    WHERE status = 'ACTIVE' AND next_review_at IS NOT NULL;
CREATE INDEX ix_padi_item ON processing_activity_data_items (data_item_id);
CREATE INDEX ix_patp_tp ON processing_activity_third_parties (third_party_id);
CREATE INDEX ix_dpias_status ON dpias (tenant_id, status);
CREATE INDEX ix_dpias_pa ON dpias (processing_activity_id);
CREATE UNIQUE INDEX uq_dpias_successor ON dpias (supersedes_id) WHERE supersedes_id IS NOT NULL;
CREATE INDEX ix_dpe_ev ON dpia_evidence (evidence_id);
CREATE INDEX ix_dpr_risk ON dpia_risks (risk_id);
CREATE INDEX ix_dpf_finding ON dpia_findings (finding_id);
CREATE INDEX ix_rr_open_due ON rights_requests (tenant_id, coalesce(extended_due_at, due_at))
    WHERE status IN ('OPEN', 'IN_PROGRESS', 'EXTENDED');
CREATE INDEX ix_rr_assignee ON rights_requests (tenant_id, assignee_person_id);
CREATE INDEX ix_rre_request ON rights_request_events (request_id, created_at);
CREATE INDEX ix_rrev_ev ON rights_request_evidence (evidence_id);

-- A decided DPIA (APPROVED, REJECTED, SUPERSEDED) is frozen. The only changes allowed are
-- APPROVED -> SUPERSEDED (its amendment was approved), next_review_at, processing_activity_id
-- -> NULL (the FK's SET NULL when the activity is deleted), updated_at (set_updated_at), and a
-- *_by_user_id going NULL (those FKs are ON DELETE SET NULL, so removing a login must not fail).

CREATE FUNCTION dpia_freeze_decided() RETURNS trigger LANGUAGE plpgsql AS $$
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

CREATE FUNCTION dpia_answers_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE st text;
BEGIN
    SELECT d.status INTO st FROM dpias d WHERE d.id = NEW.dpia_id AND d.tenant_id = NEW.tenant_id;
    IF st IS NOT NULL AND st <> 'DRAFT' THEN
        RAISE EXCEPTION 'DPIA answers can change only while the DPIA is a draft (it is %)', st;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_processing_activities_updated BEFORE UPDATE ON processing_activities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_dpias_updated BEFORE UPDATE ON dpias
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_dpias_freeze BEFORE UPDATE ON dpias
    FOR EACH ROW EXECUTE FUNCTION dpia_freeze_decided();
CREATE TRIGGER trg_dpia_answers_freeze BEFORE INSERT OR UPDATE ON dpia_answers
    FOR EACH ROW EXECUTE FUNCTION dpia_answers_freeze();
CREATE TRIGGER trg_rights_requests_updated BEFORE UPDATE ON rights_requests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: events cascade from their request (the M6 rule, see deny_update()).
CREATE TRIGGER trg_rre_immutable BEFORE UPDATE ON rights_request_events
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['privacy_deadline_policies', 'processing_activities',
      'processing_activity_data_items', 'processing_activity_third_parties', 'dpias',
      'dpia_answers', 'dpia_evidence', 'dpia_risks', 'dpia_findings', 'rights_requests',
      'rights_request_events', 'rights_request_evidence', 'rights_request_deadline_marks']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- =====================================================================================
-- ══ 1.5.0 #35 ══ VENDOR ASSESSMENTS — questionnaire templates, send, score, review
-- Mirrored in db/migrations/35-vendor-assessments.sql. If you change one, change the other.
-- Reusable vendor questionnaire templates (separate from audit `templates`: those need a bank
-- name, sit behind audits.* and have no weight / critical flag), each vendor's tier override,
-- questionnaires with snapshotted questions and a token link the vendor answers without an
-- account, their uploads, and the findings / tasks a decision opens. The OUTCOME of a review is
-- written into the existing third_party_assessments row, which is not altered, so the
-- dashboard's expiring-assessments list and v_work_queue keep working unchanged.
-- The public vendor route binds the tenant from the URL and looks sha256(token) up UNDER RLS
-- (the #56 pattern), so FORCE is safe: no SECURITY DEFINER function reads these tables. If one
-- ever does, FORCE must come off that table (see the note at the RLS section below).
-- RLS policies come from the loop at the end of this file; FORCE and grants are set here.
-- =====================================================================================

CREATE TABLE vendor_questionnaire_templates (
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

CREATE TABLE vendor_questionnaire_template_items (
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
CREATE TABLE vendor_profiles (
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
CREATE TABLE vendor_questionnaires (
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
CREATE TABLE vendor_questionnaire_answers (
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
CREATE TABLE vendor_questionnaire_files (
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
CREATE TABLE vendor_questionnaire_findings (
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
CREATE TABLE vendor_assessment_tasks (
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
CREATE TABLE vendor_reassessment_marks (
    tenant_id                 text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    third_party_assessment_id text NOT NULL,
    expires_at                iso_ts NOT NULL,
    threshold_days            smallint NOT NULL CHECK (threshold_days IN (60, 30, 0)),
    notified_at               iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (third_party_assessment_id, expires_at, threshold_days),
    CONSTRAINT vrm_asm_fk FOREIGN KEY (third_party_assessment_id, tenant_id)
        REFERENCES third_party_assessments (id, tenant_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX uq_vq_open_per_assessment ON vendor_questionnaires (third_party_assessment_id)
    WHERE status IN ('DRAFT', 'SENT', 'SUBMITTED');
CREATE INDEX ix_vq_tp ON vendor_questionnaires (tenant_id, third_party_id, created_at DESC);
CREATE INDEX ix_vq_status ON vendor_questionnaires (tenant_id, status);
CREATE INDEX ix_vq_live_token ON vendor_questionnaires (tenant_id, expires_at)
    WHERE status = 'SENT' AND token_revoked_at IS NULL;
CREATE INDEX ix_vqti_template ON vendor_questionnaire_template_items (template_id, sort_order);
CREATE INDEX ix_vqa_vq ON vendor_questionnaire_answers (questionnaire_id, sort_order);
CREATE INDEX ix_vqf_vq ON vendor_questionnaire_files (questionnaire_id);
CREATE INDEX ix_vqf_ev ON vendor_questionnaire_files (evidence_id);
CREATE INDEX ix_vqfd_finding ON vendor_questionnaire_findings (finding_id);
CREATE INDEX ix_vat_tp ON vendor_assessment_tasks (third_party_id);
CREATE UNIQUE INDEX uq_vat_reassess ON vendor_assessment_tasks (third_party_assessment_id)
    WHERE kind = 'REASSESSMENT';

CREATE TRIGGER trg_vqt_updated BEFORE UPDATE ON vendor_questionnaire_templates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_vq_updated BEFORE UPDATE ON vendor_questionnaires
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_vendor_profiles_updated BEFORE UPDATE ON vendor_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already
-- has app_rw in step with what 35 asserts. The tables have no sequences (text uuid keys).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON vendor_questionnaire_templates,
              vendor_questionnaire_template_items, vendor_profiles, vendor_questionnaires,
              vendor_questionnaire_answers, vendor_questionnaire_files,
              vendor_questionnaire_findings, vendor_assessment_tasks,
              vendor_reassessment_marks TO app_rw;
    END IF;
END $$;

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['vendor_questionnaire_templates', 'vendor_questionnaire_template_items',
      'vendor_profiles', 'vendor_questionnaires', 'vendor_questionnaire_answers',
      'vendor_questionnaire_files', 'vendor_questionnaire_findings', 'vendor_assessment_tasks',
      'vendor_reassessment_marks']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- ══ 1.6.0 #96 ══ AGENT RELAY TRANSPORT
-- No new table: transport, fleet_url, ca_mode and ca_sha256 are added in place in
-- agent_enrollments (the lines tagged [1.6.0 #96]). Mirrored in
-- db/migrations/96-agent-relay-transport.sql. If you change one, change the other.


-- ══ 1.6.0 #91 ══ CYBER CALENDAR — custom "other" events ═══════════════════════════════════
-- Mirrored in db/migrations/91-cyber-calendar-events.sql. If you change one, change the other.
-- The Cyber Calendar (/tasks?tab=calendar) merges task runs, CAPAs, the compliance calendar and
-- other modules' dates in Python (api/routers/cyber_calendar.py); this table only holds what has
-- no home anywhere else: org events, change freezes, holidays, board meetings. calendar_activities
-- and calendar_occurrences are untouched. All-day events store dates (YYYY-MM-DD), timed ones
-- local date-times (YYYY-MM-DDTHH:MM); the API keeps both ends in the same shape so the text
-- comparison in ce_ends_after_start holds. Category is lookup kind 'calendar_event_category'.
-- RLS policy from the loop at the end of this file; FORCE and grants are set here (no SECURITY
-- DEFINER function reads it).
-- =====================================================================================

CREATE TABLE calendar_events (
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
CREATE INDEX ix_calendar_events_range ON calendar_events (tenant_id, starts_on, ends_on);
CREATE INDEX ix_calendar_events_owner ON calendar_events (owner_person_id);
CREATE TRIGGER trg_calendar_events_updated BEFORE UPDATE ON calendar_events
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already has
-- app_rw in step with what 91 asserts.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON calendar_events TO app_rw;
    END IF;
END $$;
ALTER TABLE calendar_events FORCE ROW LEVEL SECURITY;


-- ══ 1.6.0 #86 ══ (reserved)
-- =====================================================================================
-- ══ 1.6.0 #86 ══ ISMS SCOPE & SoA PROFILE — questionnaire, premises, rules, SoA proposals
-- Mirrored in db/migrations/86-isms-scope-profile.sql. If you change one, change the other.
-- Scope profile (answers + premises) -> facts -> applicability rules keyed by clause ref and
-- control code -> a reviewable proposal -> applied by a person to applicability_statements and
-- controls.applicability. No existing table is altered: frameworks, SoA rows and controls change
-- only when a proposal item is accepted and applied. One profile per tenant; question keys and
-- fact vocabulary live in api/domain/scope_catalog.py, built-in rules in api/domain/scope_rules.py.
-- FORCE is safe: no SECURITY DEFINER function reads these tables. If one ever does, FORCE must
-- come off that table (see the note at the RLS section below).
-- RLS policies come from the loop at the end of this file; FORCE and grants are set here.
-- =====================================================================================

CREATE TABLE scope_profiles (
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
CREATE TABLE scope_premises (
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
CREATE TABLE scope_profile_revisions (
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
CREATE TABLE scope_applicability_rules (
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
CREATE TABLE soa_proposals (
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
CREATE TABLE soa_proposal_items (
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
CREATE TABLE scope_presets (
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

CREATE INDEX ix_scope_premises_profile ON scope_premises (profile_id, sort_order);
CREATE UNIQUE INDEX uq_sar_target ON scope_applicability_rules
    (tenant_id, target_kind, coalesce(framework_code, ''), target_ref, builtin_key);
CREATE UNIQUE INDEX uq_sop_open_per_soa ON soa_proposals (soa_id) WHERE status = 'OPEN';
CREATE INDEX ix_sop_tenant ON soa_proposals (tenant_id, created_at DESC);
CREATE INDEX ix_spi_clause ON soa_proposal_items (clause_id) WHERE clause_id IS NOT NULL;
CREATE INDEX ix_spi_control ON soa_proposal_items (control_id) WHERE control_id IS NOT NULL;
CREATE INDEX ix_spi_rule ON soa_proposal_items (rule_id) WHERE rule_id IS NOT NULL;

CREATE TRIGGER trg_scope_profiles_updated BEFORE UPDATE ON scope_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_scope_premises_updated BEFORE UPDATE ON scope_premises
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_sar_updated BEFORE UPDATE ON scope_applicability_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_sop_updated BEFORE UPDATE ON soa_proposals
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_scope_presets_updated BEFORE UPDATE ON scope_presets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: revisions cascade from their profile (the M6 rule, see deny_update()).
CREATE TRIGGER trg_spv_append_only BEFORE UPDATE ON scope_profile_revisions
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already
-- has app_rw in step with what 86 asserts. scope_profile_revisions owns the one sequence.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON scope_profiles, scope_premises,
              scope_profile_revisions, scope_applicability_rules, soa_proposals,
              soa_proposal_items, scope_presets TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE scope_profile_revisions_seq_seq TO app_rw;
    END IF;
END $$;

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['scope_profiles', 'scope_premises', 'scope_profile_revisions',
      'scope_applicability_rules', 'soa_proposals', 'soa_proposal_items', 'scope_presets']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- ══ 1.6.0 #85 ══ (reserved)

-- ══ 1.6.0 #85 ══ EMPLOYEE ACCESS REGISTER — applications, access grants, history, review links
-- Mirrored in db/migrations/85-access-register.sql. If you change one, change the other.
-- A standing record of who has access to which application, kept between access reviews. A
-- campaign can be built from it (an access_review_sources row with connector_ref
-- 'register:<application id>' and no file), and a REVOKE decided on such an entry moves the
-- grant to PENDING_REVOKE, then REVOKED once actioned (Decision 8, 29 Dec 2026). The existing
-- access_review_* tables are not altered: the entry -> grant link is the side table
-- application_access_review_links. No SECURITY DEFINER function reads these tables, so FORCE is safe.
-- RLS policies come from the loop at the end of this file; FORCE and grants are set here.
-- =====================================================================================

CREATE TABLE applications (
    id                        text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id                 text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    name                      text NOT NULL CHECK (length(btrim(name)) > 0),
    description               text,
    category                  text,                 -- lookup kind application_category (free text)
    asset_id                  text,
    third_party_id            text,
    business_owner_person_id  text,
    technical_owner_person_id text,
    criticality               text NOT NULL DEFAULT 'MEDIUM'
                              CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    auth_method               text CHECK (auth_method IN ('SSO', 'LDAP_AD', 'LOCAL', 'OTHER')),
    -- Role names that count as privileged on this system: a grant holding one is shown as such
    -- even when its privilege_level was left STANDARD.
    privileged_roles          text[] NOT NULL DEFAULT '{}',
    status                    text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED')),
    review_frequency_months   integer CHECK (review_frequency_months BETWEEN 1 AND 60),
    -- A review held outside AuditRail. Campaigns built from the register count on their own.
    last_reviewed_at          iso_ts,
    created_by_user_id        text REFERENCES users(id) ON DELETE SET NULL,
    created_at                iso_ts NOT NULL DEFAULT now_iso(),
    updated_at                iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT app_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE SET NULL (asset_id),
    CONSTRAINT app_tp_fk FOREIGN KEY (third_party_id, tenant_id)
        REFERENCES third_parties (id, tenant_id) ON DELETE SET NULL (third_party_id),
    CONSTRAINT app_business_owner_fk FOREIGN KEY (business_owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (business_owner_person_id),
    CONSTRAINT app_technical_owner_fk FOREIGN KEY (technical_owner_person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (technical_owner_person_id)
);

-- One account on one application. person_id NULL = orphaned, or a service / shared account.
-- RESTRICT from applications: an application with any access history is retired, not deleted.
CREATE TABLE application_access_grants (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    application_id     text NOT NULL,
    person_id          text,
    account_name       text NOT NULL CHECK (length(btrim(account_name)) > 0),
    email              text,
    role               text,
    privilege_level    text NOT NULL DEFAULT 'STANDARD'
                       CHECK (privilege_level IN ('STANDARD', 'PRIVILEGED', 'ADMIN')),
    access_type        text NOT NULL DEFAULT 'USER'
                       CHECK (access_type IN ('USER', 'SERVICE_ACCOUNT', 'SHARED', 'TEMPORARY')),
    mfa_status         text NOT NULL DEFAULT 'UNKNOWN' CHECK (mfa_status IN ('ENABLED', 'DISABLED', 'UNKNOWN')),
    last_login         iso_ts,
    granted_at         iso_ts,
    expires_at         iso_ts,
    revoked_at         iso_ts,
    status             text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PENDING_REVOKE', 'REVOKED')),
    source             text NOT NULL DEFAULT 'MANUAL' CHECK (source IN ('MANUAL', 'IMPORT', 'ACCESS_REVIEW')),
    notes              text,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT aag_revoked_has_date CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
    CONSTRAINT aag_application_fk FOREIGN KEY (application_id, tenant_id)
        REFERENCES applications (id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT aag_person_fk FOREIGN KEY (person_id, tenant_id)
        REFERENCES people (id, tenant_id) ON DELETE SET NULL (person_id)
);

-- Append-only (deny_update below); DELETE stays allowed so a grant's deletion cascades. kind
-- EXPIRY_NOTIFIED is the daily job's dedupe mark (field_changes holds the expiry it rang for).
-- The entry FK is NO ACTION, not SET NULL: SET NULL is an UPDATE, which deny_update refuses, and
-- an entry that carries an event (decided, so its campaign started) can never be deleted anyway.
CREATE TABLE application_access_events (
    id                     text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id              text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    grant_id               text NOT NULL,
    kind                   text NOT NULL
                           CHECK (kind IN ('CREATED', 'UPDATED', 'STATUS', 'EXPIRY_NOTIFIED')),
    from_status            text,
    to_status              text,
    field_changes          jsonb NOT NULL DEFAULT '{}'::jsonb,
    actor_user_id          text REFERENCES users(id) ON DELETE SET NULL,
    access_review_entry_id text,
    reason                 text,
    -- Insertion order: created_at is second-resolution (the access_review_decisions rule).
    seq                    bigserial NOT NULL,
    created_at             iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT aae_grant_fk FOREIGN KEY (grant_id, tenant_id)
        REFERENCES application_access_grants (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT aae_entry_fk FOREIGN KEY (access_review_entry_id, tenant_id)
        REFERENCES access_review_entries (id, tenant_id)
);

-- Which register grant an access-review entry was built from. Entries without a row here came
-- from a CSV / xlsx upload and behave exactly as before.
CREATE TABLE application_access_review_links (
    entry_id   text PRIMARY KEY,
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    grant_id   text NOT NULL,
    created_at iso_ts NOT NULL DEFAULT now_iso(),
    CONSTRAINT aarl_entry_fk FOREIGN KEY (entry_id, tenant_id)
        REFERENCES access_review_entries (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT aarl_grant_fk FOREIGN KEY (grant_id, tenant_id)
        REFERENCES application_access_grants (id, tenant_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX uq_applications_name ON applications (tenant_id, lower(name));
CREATE UNIQUE INDEX uq_aag_live_account ON application_access_grants (application_id, lower(account_name))
    WHERE status <> 'REVOKED';
CREATE INDEX ix_aag_person ON application_access_grants (tenant_id, person_id);
CREATE INDEX ix_aag_expiring ON application_access_grants (tenant_id, expires_at)
    WHERE status = 'ACTIVE' AND expires_at IS NOT NULL;
CREATE INDEX ix_aae_grant ON application_access_events (grant_id, created_at, seq);
CREATE INDEX ix_aae_entry ON application_access_events (access_review_entry_id);
CREATE INDEX ix_aarl_grant ON application_access_review_links (grant_id);

CREATE TRIGGER trg_applications_updated BEFORE UPDATE ON applications
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_aag_updated BEFORE UPDATE ON application_access_grants
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- UPDATE denied, DELETE allowed: events cascade from their grant (the M6 rule, see deny_update()).
CREATE TRIGGER trg_aae_immutable BEFORE UPDATE ON application_access_events
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- 25 grants on every table and sequence too; this keeps a schema.sql-only build on a cluster
-- that already has app_rw in step with what 85 asserts.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON applications, application_access_grants,
              application_access_events, application_access_review_links TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE application_access_events_seq_seq TO app_rw;
    END IF;
END $$;

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['applications', 'application_access_grants',
      'application_access_events', 'application_access_review_links']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- ══ 1.6.0 #87 ══ (reserved)

-- =====================================================================================
-- ══ 1.6.0 #87 ══ NETWORK DIAGRAMS — version snapshots and labels, asset and SoA links
-- Mirrored in db/migrations/87-network-diagrams.sql. If you change one, change the other.
-- A diagram is a document (document_type and content_format 'DIAGRAM', widened in place above)
-- whose version content is the Excalidraw scene JSON, so the approval, publish and freeze
-- machinery applies to it unchanged. The server cannot draw a scene (it has no JS runtime), so
-- the browser exports PNG + SVG and they are stored here with the content hash they were drawn
-- from: submit and publish refuse a snapshot of an older scene, so approvers approve exactly the
-- picture that is frozen. Labels and snapshots are side tables, so the shared
-- freeze_published_version() is not replaced; each has its own freeze trigger instead.
-- FORCE is safe: no SECURITY DEFINER function reads these tables.
-- RLS policies come from the loop at the end of this file; FORCE and grants are set here.
-- =====================================================================================

-- PNG is a DOC_IMAGE file, so image_resolver embeds it in the PDF and DOCX. SVG is GENERIC and
-- only ever served as an attachment: it is markup that can carry script.
CREATE TABLE document_version_snapshots (
    id                  text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    document_version_id text NOT NULL,
    format              text NOT NULL CHECK (format IN ('PNG', 'SVG')),
    file_id             text NOT NULL,
    sha256              text NOT NULL,
    width               integer CHECK (width > 0),
    height              integer CHECK (height > 0),
    content_sha256      text NOT NULL,
    created_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
    created_at          iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (document_version_id, format),
    CONSTRAINT dvs_version_fk FOREIGN KEY (document_version_id, tenant_id)
        REFERENCES document_versions (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT dvs_file_fk FOREIGN KEY (file_id, tenant_id)
        REFERENCES files (id, tenant_id) ON DELETE RESTRICT
);

-- "v1.0 — Production LAN 2026": a human name for a version, beside the generated major.minor.
CREATE TABLE document_version_labels (
    document_version_id text PRIMARY KEY,
    tenant_id           text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    label               text NOT NULL CHECK (length(btrim(label)) > 0 AND length(label) <= 80),
    updated_by_user_id  text REFERENCES users(id) ON DELETE SET NULL,
    updated_at          iso_ts NOT NULL DEFAULT now_iso(),
    CONSTRAINT dvl_version_fk FOREIGN KEY (document_version_id, tenant_id)
        REFERENCES document_versions (id, tenant_id) ON DELETE CASCADE
);

-- Any document, not only diagrams, can support an asset or an SoA clause. Both sides CASCADE,
-- so neither a document delete nor an asset delete is blocked by a link.
CREATE TABLE asset_documents (
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    asset_id           text NOT NULL,
    document_id        text NOT NULL,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (asset_id, document_id),
    CONSTRAINT ad_asset_fk FOREIGN KEY (asset_id, tenant_id)
        REFERENCES assets (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ad_document_fk FOREIGN KEY (document_id, tenant_id)
        REFERENCES documents (id, tenant_id) ON DELETE CASCADE
);

CREATE TABLE soa_clause_documents (
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    soa_id             text NOT NULL,
    clause_id          text NOT NULL,
    document_id        text NOT NULL,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (soa_id, clause_id, document_id),
    CONSTRAINT scd_soa_fk FOREIGN KEY (soa_id, tenant_id)
        REFERENCES statements_of_applicability (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT scd_clause_fk FOREIGN KEY (clause_id, tenant_id)
        REFERENCES framework_clauses (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT scd_document_fk FOREIGN KEY (document_id, tenant_id)
        REFERENCES documents (id, tenant_id) ON DELETE CASCADE
);

CREATE INDEX ix_dvs_file ON document_version_snapshots (file_id);
CREATE INDEX ix_ad_document ON asset_documents (document_id);
CREATE INDEX ix_scd_document ON soa_clause_documents (document_id);

-- Once a version is PUBLISHED or SUPERSEDED its snapshot and label are part of the signed
-- record, like its content. Only who-did-it columns may still change (a deleted user's id goes
-- to NULL). A cascade from deleting the version itself finds no version row and is allowed.
CREATE FUNCTION dv_snapshot_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = OLD.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'version % is published and immutable; its snapshot cannot be removed',
                OLD.document_version_id;
        END IF;
        IF ROW(NEW.document_version_id, NEW.format, NEW.file_id, NEW.sha256, NEW.width, NEW.height,
               NEW.content_sha256)
           IS DISTINCT FROM ROW(OLD.document_version_id, OLD.format, OLD.file_id, OLD.sha256,
               OLD.width, OLD.height, OLD.content_sha256) THEN
            RAISE EXCEPTION 'version % is published and immutable; its snapshot cannot change',
                OLD.document_version_id;
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = NEW.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'INSERT' OR NEW.document_version_id IS DISTINCT FROM OLD.document_version_id THEN
            RAISE EXCEPTION 'version % is published and immutable; its snapshot cannot change',
                NEW.document_version_id;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION dv_label_freeze() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = OLD.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'version % is published and immutable; its label cannot be removed',
                OLD.document_version_id;
        END IF;
        IF ROW(NEW.document_version_id, NEW.label)
           IS DISTINCT FROM ROW(OLD.document_version_id, OLD.label) THEN
            RAISE EXCEPTION 'version % is published and immutable; its label cannot change',
                OLD.document_version_id;
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND EXISTS (
            SELECT 1 FROM document_versions v
             WHERE v.id = NEW.document_version_id AND v.status IN ('PUBLISHED', 'SUPERSEDED')) THEN
        IF TG_OP = 'INSERT' OR NEW.document_version_id IS DISTINCT FROM OLD.document_version_id THEN
            RAISE EXCEPTION 'version % is published and immutable; its label cannot change',
                NEW.document_version_id;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER trg_dvs_freeze BEFORE INSERT OR UPDATE OR DELETE ON document_version_snapshots
    FOR EACH ROW EXECUTE FUNCTION dv_snapshot_freeze();
CREATE TRIGGER trg_dvl_freeze BEFORE INSERT OR UPDATE OR DELETE ON document_version_labels
    FOR EACH ROW EXECUTE FUNCTION dv_label_freeze();
CREATE TRIGGER trg_dvl_updated BEFORE UPDATE ON document_version_labels
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already
-- has app_rw in step with what 87 asserts. The tables have no sequences (text keys).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON document_version_snapshots,
              document_version_labels, asset_documents, soa_clause_documents TO app_rw;
    END IF;
END $$;

-- FORCE as well as the loop's ENABLE: no SECURITY DEFINER function reads these tables.
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['document_version_snapshots', 'document_version_labels',
      'asset_documents', 'soa_clause_documents']
  LOOP
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r);
  END LOOP;
END $$;


-- ══ 1.6.0 #93 ══ CUSTOM VAPT SCAN SCOPE — handpicked Nuclei templates beside the presets
-- Mirrored in db/migrations/93-vapt-custom-scope.sql. If you change one, change the other.
-- No new table: the profile CHECKs gain 'CUSTOM' and vuln_scan_schedules / vuln_scans gain
-- their scope columns in place, on the lines tagged `-- [1.6.0 #93 profile + scope]`. Both
-- tables keep the ENABLE + FORCE row-level security and tenant_isolation policy from #69.


-- ══ 1.6.0 #97 ══ SERVERS & CONTROL TESTS POLISH — manual host kind, 15-minute bundled Fleet sync
-- Mirrored in db/migrations/97-servers-polish.sql. If you change one, change the other.
-- No new table: integration_hosts gains host_kind_override in place, on the line tagged
-- `-- [1.6.0 #97]`, and keeps the ENABLE + FORCE row-level security and tenant_isolation policy
-- from #36. The effective kind is coalesce(host_kind_override, host_kind).
-- The migration's other half is data, not schema: an existing bundled Fleet connector still on
-- the 1440-minute default moves to 15. A fresh install gets 15 from api/domain/servers.py, so
-- the connectors.sync_interval_minutes DEFAULT (1440, for every other connector) is unchanged.


-- ══ 1.6.0 #95 ══ CONTEXT-AWARE VAPT SEVERITY — auditor-editable grading rules
-- Mirrored in db/migrations/95-vapt-context-severity.sql. If you change one, change the other.
-- The engine (api/domain/vuln_severity.py) grades every finding inside vulnerabilities.ingest():
-- exposure (vuln_scan_targets.exposure, else inferred from the IP), port, rule id, Nuclei tags,
-- asset criticality and correlated findings on the same host, against these rules in priority
-- order (the first SET wins, RAISE/LOWER compose, MANUAL is never overridden). Built-in rules
-- (builtin_key set) are seeded lazily per organisation; they can be disabled or reprioritised,
-- not deleted. Editing a rule changes no existing grade until an Admin runs "Re-grade".
-- conditions: {"ports": [int], "template_ids": [str], "tags_any": [str], "exposure_in": [str],
-- "asset_criticality_in": [str], "scanner_severity_in": [str], "with_rule_ids_on_same_host": [str]}.
-- RLS policy from the loop at the end of this file; FORCE and grants are set here (no SECURITY
-- DEFINER function reads it). The in-place columns are on the `-- [1.6.0 #95 columns]` lines.
-- =====================================================================================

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
CREATE INDEX ix_vuln_severity_rules_order ON vuln_severity_rules (tenant_id, priority);
CREATE TRIGGER trg_vuln_severity_rules_updated BEFORE UPDATE ON vuln_severity_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- vulnerabilities is created long before this table, so its FK to the rule is added here.
ALTER TABLE vulnerabilities ADD CONSTRAINT vuln_sev_rule_fk
    FOREIGN KEY (severity_rule_id, tenant_id)
    REFERENCES vuln_severity_rules (id, tenant_id) ON DELETE SET NULL (severity_rule_id);
CREATE INDEX ix_vuln_scanner_severity ON vulnerabilities (tenant_id, scanner_severity);

-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already has
-- app_rw in step with what 95 asserts.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_severity_rules TO app_rw;
    END IF;
END $$;
ALTER TABLE vuln_severity_rules FORCE ROW LEVEL SECURITY;


-- ══ 1.6.0 #92 ══ CUSTOM FLEET / OSQUERY CHECKS — Admin-authored policies on the bundled Fleet
-- Mirrored in db/migrations/92-custom-fleet-checks.sql. If you change one, change the other.
-- A custom check owns exactly one control_tests row (test_key 'custom_fleet.<slug>'). The API
-- pushes it to the BUNDLED Fleet as the global policy "AuditRail custom · <slug>" — a prefix the
-- pack sync's "AuditRail · " clean-up never matches — and maps its per-host results back as
-- host_check_results.check_key 'custom.<slug>'. A deleted check stays as a tombstone (always
-- disabled) so the control test's runs and evidence keep their history.
CREATE TABLE custom_host_checks (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    slug               text NOT NULL CHECK (slug ~ '^[a-z0-9_]{3,48}$'),
    name               text NOT NULL CHECK (length(btrim(name)) > 0),
    description        text,
    resolution         text,
    platforms          text[] NOT NULL
                       CHECK (cardinality(platforms) > 0
                              AND platforms <@ ARRAY['linux', 'windows', 'darwin']::text[]),
    severity           text NOT NULL DEFAULT 'MEDIUM'
                       CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    query              text NOT NULL
                       CHECK (length(btrim(query)) > 0 AND octet_length(query) <= 8192),
    template_key       text,
    template_params    jsonb NOT NULL DEFAULT '{}'::jsonb
                       CHECK (jsonb_typeof(template_params) = 'object'),
    enabled            boolean NOT NULL DEFAULT true,
    control_test_id    text NOT NULL,
    fleet_policy_id    bigint,                 -- the bundled Fleet's id, once pushed
    fleet_synced_at    iso_ts,                 -- NULL = a change is waiting for the next push
    fleet_sync_error   text,
    deleted_at         iso_ts,
    deleted_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    updated_by_user_id text REFERENCES users(id) ON DELETE SET NULL,
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    updated_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    UNIQUE (tenant_id, slug),
    UNIQUE (control_test_id),
    CONSTRAINT chc_deleted_is_disabled CHECK (deleted_at IS NULL OR NOT enabled),
    CONSTRAINT chc_control_test_fk FOREIGN KEY (control_test_id, tenant_id)
        REFERENCES control_tests (id, tenant_id) ON DELETE RESTRICT
);
CREATE INDEX ix_custom_host_checks_live ON custom_host_checks (tenant_id, enabled)
    WHERE deleted_at IS NULL;
CREATE TRIGGER trg_custom_host_checks_updated BEFORE UPDATE ON custom_host_checks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Append-only: exactly what SQL ran on hosts, for which systems, who changed it and when.
-- changed_by_user_id is NO ACTION on purpose: SET NULL is an UPDATE, which deny_update refuses.
CREATE TABLE custom_host_check_versions (
    id                 text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id          text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    check_id           text NOT NULL,
    seq                bigserial NOT NULL,
    query              text NOT NULL,
    query_sha256       text NOT NULL CHECK (query_sha256 ~ '^[0-9a-f]{64}$'),
    platforms          text[] NOT NULL,
    template_key       text,
    template_params    jsonb,
    changed_by_user_id text REFERENCES users(id),
    created_at         iso_ts NOT NULL DEFAULT now_iso(),
    UNIQUE (id, tenant_id),
    CONSTRAINT chcv_check_fk FOREIGN KEY (check_id, tenant_id)
        REFERENCES custom_host_checks (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ix_chcv_check ON custom_host_check_versions (check_id, seq);
CREATE TRIGGER trg_chcv_immutable BEFORE UPDATE ON custom_host_check_versions
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- The evidence a passing control-test run wrote (#92 writes it for custom checks only).
CREATE TABLE control_test_evidence (
    tenant_id   text NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    run_id      text NOT NULL,
    evidence_id text NOT NULL,
    created_at  iso_ts NOT NULL DEFAULT now_iso(),
    PRIMARY KEY (run_id, evidence_id),
    CONSTRAINT ctev_run_fk FOREIGN KEY (run_id, tenant_id)
        REFERENCES control_test_runs (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT ctev_evidence_fk FOREIGN KEY (evidence_id, tenant_id)
        REFERENCES evidence (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX ix_ctev_evidence ON control_test_evidence (evidence_id);

-- 25 grants on every table too; this keeps a schema.sql-only build on a cluster that already has
-- app_rw in step with what 92 asserts (the bigserial's sequence included).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON custom_host_checks, custom_host_check_versions,
              control_test_evidence TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE custom_host_check_versions_seq_seq TO app_rw;
    END IF;
END $$;
ALTER TABLE custom_host_checks FORCE ROW LEVEL SECURITY;
ALTER TABLE custom_host_check_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE control_test_evidence FORCE ROW LEVEL SECURITY;


-- =====================================================================================
-- VIEWS — the dashboard is SELECTs, not hand-written UNIONs in Python.
-- NOTE: api/database.py reflects with views=False, so t('...') CANNOT see these. They are
-- for raw-SQL reads (conn.execute(text(...))), exports and reporting — not Core queries.
-- EVERY view here is `security_invoker = true` (#48, #55): a plain view reads its tables as
-- its OWNER, who is exempt from RLS, so app_rw would see every tenant's rows through it.
-- api/main.py's _INVOKER_VIEWS must list each view (a test fails otherwise). Needs PG 15+.
-- =====================================================================================

-- Contract dates are authoritative over the stored flag.
CREATE VIEW v_people_effective_state WITH (security_invoker = true) AS
SELECT p.*,
       CASE WHEN p.state = 'INACTIVE' THEN 'INACTIVE'
            WHEN p.contract_end_date IS NOT NULL
             AND p.contract_end_date::date < current_date THEN 'INACTIVE'
            ELSE 'ACTIVE' END AS effective_state
  FROM people p;

-- D-MOAT. 60 days matches api/util.evidence_status(soon_days=60) — keep them in step.
-- `e.*` is expanded when the view is created: after adding a column to evidence, rebuild the
-- view on live databases (db/migrations/48-evidence-freshness-view.sql; main.py checks it).
-- security_invoker: a plain view reads `evidence` as its OWNER, who is exempt from RLS, so
-- app_rw saw every tenant's rows through it (#48). Needs PostgreSQL 15+.
CREATE VIEW v_evidence_freshness WITH (security_invoker = true) AS
SELECT e.*,
       (e.valid_until::date - current_date) AS days_to_expiry,
       (e.state = 'FULFILLED' AND e.valid_until IS NOT NULL
        AND e.valid_until::date < current_date) AS is_expired,
       (e.state = 'FULFILLED' AND e.valid_until IS NOT NULL
        AND e.valid_until::date BETWEEN current_date AND current_date + 60) AS is_expiring
  FROM evidence e;

-- ***THE GAP LIST*** (E1 + D-MOAT in ONE query): every control requirement with no FRESH
-- FULFILLED evidence. This is what kills the last-moment scramble.
-- Two fixes over the drafts (the M1 fix):
--   1. cadence_months is USED, not just selected. Effective expiry =
--      coalesce(valid_until, issued_at + cadence_months) — so an UNDATED artifact against a
--      12-month requirement still goes STALE. Previously it never could.
--   2. Ranking is by EFFECTIVE expiry, not `coalesce(valid_until,'infinity')`, which sorted
--      no-expiry evidence FIRST and let one legacy NULL-expiry upload mask the gap forever.
CREATE VIEW v_evidence_gaps WITH (security_invoker = true) AS
SELECT r.tenant_id, r.id AS requirement_id, r.control_id, c.code AS control_code,
       c.statement, r.evidence_type, r.cadence_months, r.is_mandatory, c.owner_person_id,
       CASE WHEN e.id IS NULL THEN 'MISSING' ELSE 'STALE' END AS gap_kind,
       e.id AS stale_evidence_id, e.effective_until
  FROM control_evidence_requirements r
  JOIN controls c ON c.id = r.control_id
                 AND c.status = 'active' AND c.applicability = 'applicable'
  LEFT JOIN LATERAL (
       SELECT ev.id,
              coalesce(ev.valid_until::date,
                       CASE WHEN ev.issued_at IS NOT NULL AND r.cadence_months IS NOT NULL
                            THEN (ev.issued_at::date + (r.cadence_months || ' months')::interval)::date
                       END) AS effective_until
         FROM evidence ev
        WHERE ev.requirement_id = r.id
          AND ev.state = 'FULFILLED'
        ORDER BY coalesce(ev.valid_until::date,
                          CASE WHEN ev.issued_at IS NOT NULL AND r.cadence_months IS NOT NULL
                               THEN (ev.issued_at::date + (r.cadence_months || ' months')::interval)::date
                          END,
                          '-infinity'::date) DESC          -- undated ranks LAST, not first
        LIMIT 1) e ON true
 WHERE e.id IS NULL
    OR e.effective_until IS NULL                            -- undated + no cadence = unprovable
    OR e.effective_until < current_date;

-- D-AUDIENCE. Who SHOULD attest a published version, resolved from the audience rules —
-- computed live from people, so someone hired AFTER publish appears immediately.
CREATE VIEW v_document_expected_signers WITH (security_invoker = true) AS
SELECT DISTINCT dv.id AS document_version_id, dv.tenant_id, p.id AS person_id
  FROM document_versions dv
  JOIN documents d          ON d.id = dv.document_id
  JOIN document_audiences a ON a.document_id = d.id
  JOIN v_people_effective_state p ON p.tenant_id = d.tenant_id
   AND p.effective_state = 'ACTIVE'                         -- leavers never hold coverage down
   AND (a.rule = 'ALL_EMPLOYEES'
     OR (a.rule = 'DEPARTMENT' AND p.department = a.value)
     OR (a.rule = 'EXPLICIT'   AND p.id = a.person_id))
 WHERE dv.status = 'PUBLISHED';

-- P9 coverage %: "87% of staff have signed v3.0" — the number we show a bank.
-- Computed against the LIVE audience, not against the signature rows materialised at
-- publish: a person hired after publish has no signature row, and counting only those rows
-- reports 100% while they have never attested (the M4 fix).
-- EXEMPT people leave BOTH sides of the ratio (an exemption excuses a person, it must not
-- drag the % down): `expected` counts audience members who are not EXEMPT for this version,
-- `signed` counts the SIGNED. Join is unfiltered so the FILTERs can see the EXEMPT state.
CREATE VIEW v_document_coverage WITH (security_invoker = true) AS
SELECT dv.tenant_id, dv.document_id, dv.id AS version_id, dv.version_label,
       count(*) FILTER (WHERE s.state IS DISTINCT FROM 'EXEMPT')          AS expected,
       count(*) FILTER (WHERE s.state = 'SIGNED')                         AS signed,
       count(*) FILTER (WHERE s.state IS DISTINCT FROM 'EXEMPT'
                          AND s.state IS DISTINCT FROM 'SIGNED')          AS outstanding,
       round(100.0 * count(*) FILTER (WHERE s.state = 'SIGNED')
             / nullif(count(*) FILTER (WHERE s.state IS DISTINCT FROM 'EXEMPT'), 0), 1)
                                                                          AS coverage_pct
  FROM document_versions dv
  JOIN v_document_expected_signers x ON x.document_version_id = dv.id
  LEFT JOIN document_signatures s ON s.document_version_id = dv.id
                                 AND s.person_id = x.person_id
 WHERE dv.status = 'PUBLISHED'
 GROUP BY dv.tenant_id, dv.document_id, dv.id, dv.version_label;

-- Anyone in the audience with no signature row at all — the queue that re-materialises them.
CREATE VIEW v_document_missing_signature_rows WITH (security_invoker = true) AS
SELECT x.tenant_id, x.document_version_id, x.person_id
  FROM v_document_expected_signers x
  LEFT JOIN document_signatures s ON s.document_version_id = x.document_version_id
                                 AND s.person_id = x.person_id
 WHERE s.id IS NULL;

-- D-GENERATED drift: is a published register document stale vs its live register?
-- Uses row COUNT as well as max(updated_at): a max() probe alone cannot see a DELETION, so
-- removing a risk after publish left the document silently misrepresenting the register —
-- the exact failure D-GENERATED exists to prevent (the M2 fix). generator_key is also
-- CHECK-constrained on documents, so a typo can no longer fall through this CASE to NULL.
CREATE VIEW v_generated_document_drift WITH (security_invoker = true) AS
SELECT d.tenant_id, d.id AS document_id, d.title, d.generator_key,
       dv.version_label, dv.published_at,
       dv.source_row_count, src.row_count      AS current_row_count,
       dv.source_max_updated_at, src.last_change,
       (src.row_count IS DISTINCT FROM dv.source_row_count
        OR src.last_change IS DISTINCT FROM dv.source_max_updated_at) AS is_stale
  FROM documents d
  JOIN document_versions dv ON dv.id = d.current_published_version_id
  JOIN LATERAL (
       SELECT CASE d.generator_key
         WHEN 'risk_list'        THEN (SELECT count(*) FROM risks         WHERE tenant_id = d.tenant_id)
         WHEN 'asset_list'       THEN (SELECT count(*) FROM assets        WHERE tenant_id = d.tenant_id)
         WHEN 'data_list'        THEN (SELECT count(*) FROM data_items    WHERE tenant_id = d.tenant_id)
         WHEN 'third_party_list' THEN (SELECT count(*) FROM third_parties WHERE tenant_id = d.tenant_id)
         WHEN 'obligation_list'  THEN (SELECT count(*) FROM obligations   WHERE tenant_id = d.tenant_id)
         WHEN 'incident_list'    THEN (SELECT count(*) FROM incidents     WHERE tenant_id = d.tenant_id)
         WHEN 'finding_list'     THEN (SELECT count(*) FROM findings      WHERE tenant_id = d.tenant_id)
         WHEN 'training_records' THEN (SELECT count(*) FROM training_assignments WHERE tenant_id = d.tenant_id)
       END AS row_count,
       CASE d.generator_key
         WHEN 'risk_list'        THEN (SELECT max(updated_at) FROM risks         WHERE tenant_id = d.tenant_id)
         WHEN 'asset_list'       THEN (SELECT max(updated_at) FROM assets        WHERE tenant_id = d.tenant_id)
         WHEN 'data_list'        THEN (SELECT max(updated_at) FROM data_items    WHERE tenant_id = d.tenant_id)
         WHEN 'third_party_list' THEN (SELECT max(updated_at) FROM third_parties WHERE tenant_id = d.tenant_id)
         WHEN 'obligation_list'  THEN (SELECT max(updated_at) FROM obligations   WHERE tenant_id = d.tenant_id)
         WHEN 'incident_list'    THEN (SELECT max(updated_at) FROM incidents     WHERE tenant_id = d.tenant_id)
         WHEN 'finding_list'     THEN (SELECT max(updated_at) FROM findings      WHERE tenant_id = d.tenant_id)
         WHEN 'training_records' THEN (SELECT max(updated_at) FROM training_assignments WHERE tenant_id = d.tenant_id)
       END AS last_change) src ON true
 WHERE d.write_mode = 'GENERATED' AND d.status = 'ACTIVE';
-- Definitive check (use at publish time): re-render and compare against
-- document_versions.content_sha256. The view is the cheap always-on probe.

-- F5: the SoA's reason-for-inclusion is DERIVED from the graph, never stored.
CREATE VIEW v_soa_reason_for_inclusion WITH (security_invoker = true) AS
SELECT s.id AS soa_id, s.tenant_id, fc.id AS clause_id, fc.ref, fc.title,
       aps.applicable, aps.justification,
       EXISTS (SELECT 1 FROM control_clause_map m JOIN risk_links rl ON rl.control_id = m.control_id
                WHERE m.clause_id = fc.id AND rl.target_kind = 'CONTROL')      AS by_risk_assessment,
       EXISTS (SELECT 1 FROM obligations o WHERE o.clause_id = fc.id
                 AND o.type = 'LEGAL')                                         AS by_legal_requirement,
       EXISTS (SELECT 1 FROM obligations o WHERE o.clause_id = fc.id
                 AND o.type = 'CONTRACTUAL')                                   AS by_contractual_obligation,
       EXISTS (SELECT 1 FROM control_clause_map m JOIN controls c ON c.id = m.control_id
                WHERE m.clause_id = fc.id AND c.status = 'active')             AS by_business_requirement
  FROM statements_of_applicability s
  JOIN framework_clauses fc ON fc.framework_id = s.framework_id
  LEFT JOIN applicability_statements aps ON aps.soa_id = s.id AND aps.clause_id = fc.id;

-- Compat for the org-level findings move (R9): the shape the old
-- findings-per-assessment handlers expect. Raw SQL / exports only (see the views=False note).
CREATE VIEW v_assessment_findings WITH (security_invoker = true) AS
SELECT f.*, fa.assessment_id, fa.response_id, fa.raised_by_user_id, fa.raised_at
  FROM findings f JOIN finding_assessments fa ON fa.finding_id = f.id;

-- ***THE DASHBOARD.*** Everything anyone owes, one shape, one ORDER BY. Every branch hits a
-- partial index above. Not an API contract — swap for a matview if it ever slows down.
--   SELECT * FROM v_work_queue WHERE tenant_id = $1 AND due_on <= to_char(...)
CREATE VIEW v_work_queue WITH (security_invoker = true) AS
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


-- =====================================================================================
-- ROW-LEVEL SECURITY — defence in depth against one forgotten WHERE tenant_id.
-- ENABLE (not FORCE) is deliberate: the API currently connects as the schema OWNER, and a
-- table owner is exempt from RLS unless FORCE is set. So this is INERT today and breaks
-- nothing, but is ready the moment the API switches to the app_rw role — which it MUST do
-- before M15 puts the trust portal on the public internet.
--
-- To activate:
--   1. CREATE ROLE app_rw LOGIN PASSWORD '...';  GRANT SELECT,INSERT,UPDATE,DELETE
--      ON ALL TABLES IN SCHEMA public TO app_rw;
--   2. point api/config.settings.database_url at app_rw
--   3. in api/database.get_conn(), per checkout:
--        conn.execute(text("SELECT set_config('audit_rail.tenant_id', :t, true)"), {"t": tid})
--      -- set_config takes a BIND PARAMETER. Never `SET x = '<literal>'`: that cannot be
--      -- parameterised and so invites string interpolation into SQL.
--   4. ALTER TABLE ... FORCE ROW LEVEL SECURITY (or keep app_rw a non-owner).
-- =====================================================================================
CREATE FUNCTION current_tenant() RETURNS text LANGUAGE sql STABLE AS $$
    SELECT nullif(current_setting('audit_rail.tenant_id', true), '') $$;

-- Pre-tenant lookups (issue #25). These run before any tenant is known, on RLS-protected
-- tables, so each is a narrow SECURITY DEFINER function owned by the schema owner (which is
-- not subject to RLS; this holds only while the owner is NOT forced, so never add FORCE to
-- these tables). Each returns one tenant id, or one user's memberships, and nothing more.
-- The app role gets EXECUTE via db/migrations/25-row-level-security.sql.
CREATE FUNCTION auth_memberships(p_user text)
RETURNS TABLE (tenant_id text, role text, tenant_name text, super_admin_user_id text,
               created_at iso_ts, id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT m.tenant_id, m.role, tn.name, tn.super_admin_user_id, m.created_at, m.id
      FROM tenant_members m JOIN tenants tn ON tn.id = m.tenant_id
     WHERE m.user_id = p_user
     ORDER BY m.created_at, m.id $$;

CREATE FUNCTION signing_token_tenant(p_hash text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT st.tenant_id FROM signing_tokens st WHERE st.token_hash = p_hash $$;

CREATE FUNCTION invite_token_tenant(p_hash text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT ui.tenant_id FROM user_invites ui WHERE ui.token_hash = p_hash $$;


CREATE FUNCTION api_token_tenant(p_prefix text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT at.tenant_id FROM api_tokens at WHERE at.token_prefix = p_prefix $$;

-- #33: the public trust page. A tenant id only for a PUBLISHED page, so an unpublished slug and
-- an unknown one are indistinguishable to the caller. Mirrored in 33-trust-center.sql.
CREATE FUNCTION trust_center_tenant(p_slug text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT tc.tenant_id FROM trust_center tc WHERE tc.slug = p_slug AND tc.is_published $$;

-- #33: a granted visitor's private access link (sha256 of the token).
CREATE FUNCTION trust_access_tenant(p_hash text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT a.tenant_id FROM trust_center_document_access a WHERE a.access_token_hash = p_hash $$;

-- #33: startup asks this before any tenant is bound, so it can refuse to run a published trust
-- page without TRUST_LINK_SECRET. One boolean across all tenants; nothing else leaves.
CREATE FUNCTION trust_center_any_published() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT EXISTS (SELECT 1 FROM trust_center tc WHERE tc.is_published) $$;
-- Only app_rw may call them (the owner always can). On a cluster where app_rw does not exist
-- yet, scripts/init_db.py re-runs 33-trust-center.sql after 25 creates the role.
REVOKE EXECUTE ON FUNCTION trust_center_tenant(text), trust_access_tenant(text),
    trust_center_any_published() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT EXECUTE ON FUNCTION trust_center_tenant(text), trust_access_tenant(text),
    trust_center_any_published() TO app_rw;
    END IF;
END $$;

DO $$ DECLARE r record; BEGIN
  FOR r IN
    SELECT c.relname FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id'
     WHERE n.nspname = 'public' AND c.relkind = 'r'
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.relname);
    EXECUTE format($f$CREATE POLICY tenant_isolation ON %I
                      USING (tenant_id = current_tenant())
                      WITH CHECK (tenant_id = current_tenant())$f$, r.relname);
  END LOOP;
END $$;
