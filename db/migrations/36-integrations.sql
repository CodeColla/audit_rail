-- #36 — Integrations tab foundation and the GitHub evidence connector. Hand-applied; there is
-- no migration tool.
--
-- Run it on a 1.3.0 database, as the SCHEMA OWNER (or a superuser), in the 1.4.0 order
-- (36, 66, 67, 68, 69, 56, 70, 37), before the 1.4.0 API starts:
--
--     psql "$OWNER_URL" -v ON_ERROR_STOP=1 -f db/migrations/36-integrations.sql
--
-- What it does:
--   1. Eight new tenant tables: connectors, connector_syncs, connector_sync_errors,
--      connector_objects, evidence_sources, connector_evidence_snapshots, integration_hosts and
--      host_check_results, with their indexes and triggers.
--   2. Provenance for collected evidence lives in evidence_sources, a 1:1 side table. Nothing is
--      added to `evidence`: v_evidence_freshness is an `e.*` view checked at boot (_STAR_VIEWS),
--      so a new evidence column would stop the API until the view was rebuilt.
--   3. Grants for app_rw, ENABLE + FORCE row-level security and a tenant_isolation policy on
--      all eight. FORCE is safe here (unlike the definer-function tables of 25): no SECURITY
--      DEFINER function reads these tables, and FK checks and cascades bypass RLS anyway.
--   4. The `connectors` permission module on every organisation's SYSTEM roles: Admin view +
--      add + edit + delete, Editor view, Viewer view. Custom roles are left alone.
--
-- Safe to run more than once: every statement is guarded or idempotent, and a second run
-- changes nothing. main.py refuses to start against a database that lacks these tables.
--
-- Mirrors db/schema.sql §1.4.0 #36. If you change one, change the other. The permission
-- backfill is data only and mirrors SYSTEM_ROLES in api/core/permissions.py.

DO $$
BEGIN
    IF NOT (
        (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)
        OR EXISTS (SELECT 1 FROM pg_tables
                    WHERE schemaname = 'public' AND tablename = 'roles'
                      AND pg_has_role(current_user, tableowner, 'USAGE'))
    ) THEN
        RAISE EXCEPTION 'run 36-integrations.sql as the schema owner: % cannot see every organisation''s roles', current_user;
    END IF;
END $$;

-- ── tables ──────────────────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS connectors (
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

CREATE TABLE IF NOT EXISTS connector_syncs (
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

CREATE TABLE IF NOT EXISTS connector_sync_errors (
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

CREATE TABLE IF NOT EXISTS connector_objects (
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

CREATE TABLE IF NOT EXISTS evidence_sources (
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
CREATE TABLE IF NOT EXISTS connector_evidence_snapshots (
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

CREATE TABLE IF NOT EXISTS integration_hosts (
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
    UNIQUE (id, tenant_id),
    UNIQUE (connector_id, external_id),
    FOREIGN KEY (connector_id, tenant_id) REFERENCES connectors (id, tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id, tenant_id) REFERENCES assets (id, tenant_id) ON DELETE SET NULL (asset_id)
);

CREATE TABLE IF NOT EXISTS host_check_results (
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
CREATE INDEX IF NOT EXISTS ix_connectors_due ON connectors (tenant_id, next_sync_at)
    WHERE status IN ('ACTIVE', 'ERROR') AND auto_sync;
-- The lease: at most one RUNNING sync (or test) per connector, enforced by the database.
CREATE UNIQUE INDEX IF NOT EXISTS uq_connector_sync_running ON connector_syncs (connector_id)
    WHERE status = 'RUNNING';
CREATE INDEX IF NOT EXISTS ix_connector_syncs_recent ON connector_syncs (connector_id, started_at DESC);
CREATE INDEX IF NOT EXISTS ix_connector_syncs_lease ON connector_syncs (tenant_id, lease_until)
    WHERE status = 'RUNNING';
CREATE INDEX IF NOT EXISTS ix_connector_sync_errors_recent
    ON connector_sync_errors (connector_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS ix_connector_objects_type ON connector_objects (tenant_id, object_type);
CREATE UNIQUE INDEX IF NOT EXISTS uq_evidence_source_key ON evidence_sources (connector_id, evidence_key)
    WHERE connector_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_evidence_sources_tenant ON evidence_sources (tenant_id, source_type);
CREATE INDEX IF NOT EXISTS ix_connector_snapshots_evidence
    ON connector_evidence_snapshots (evidence_id, collected_at DESC);
CREATE INDEX IF NOT EXISTS ix_integration_hosts_hostname ON integration_hosts (tenant_id, hostname);
CREATE INDEX IF NOT EXISTS ix_integration_hosts_ips ON integration_hosts USING gin (ip_addresses);
CREATE INDEX IF NOT EXISTS ix_host_checks_key ON host_check_results (tenant_id, check_key, result);

-- ── triggers ────────────────────────────────────────────────────────────────────────────

DROP TRIGGER IF EXISTS trg_connectors_updated ON connectors;
CREATE TRIGGER trg_connectors_updated BEFORE UPDATE ON connectors
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
DROP TRIGGER IF EXISTS trg_integration_hosts_updated ON integration_hosts;
CREATE TRIGGER trg_integration_hosts_updated BEFORE UPDATE ON integration_hosts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
DROP TRIGGER IF EXISTS trg_connector_snapshots_immutable ON connector_evidence_snapshots;
CREATE TRIGGER trg_connector_snapshots_immutable BEFORE UPDATE ON connector_evidence_snapshots
    FOR EACH ROW EXECUTE FUNCTION deny_update();

-- ── grants and row-level security ───────────────────────────────────────────────────────

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON connectors, connector_syncs, connector_sync_errors,
            connector_objects, evidence_sources, connector_evidence_snapshots, integration_hosts,
            host_check_results TO app_rw;
    END IF;
END $$;

DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['connectors', 'connector_syncs', 'connector_sync_errors',
        'connector_objects', 'evidence_sources', 'connector_evidence_snapshots',
        'integration_hosts', 'host_check_results']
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

-- ── RBAC: the connectors module on every organisation's system roles ────────────────────
-- The Super Admin needs no rows (they hold every permission in code). Memberships with no
-- role_id resolve through SYSTEM_ROLES in code and need nothing.

INSERT INTO role_permissions (role_id, module, action)
SELECT r.id, 'connectors', a.action
  FROM roles r
  JOIN (VALUES ('Admin', 'view'), ('Admin', 'add'), ('Admin', 'edit'), ('Admin', 'delete'),
               ('Editor', 'view'),
               ('Viewer', 'view')) AS a(role_name, action)
    ON a.role_name = r.name
 WHERE r.is_system = 1
ON CONFLICT (role_id, module, action) DO NOTHING;
