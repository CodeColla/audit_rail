import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from api.core.config import INSECURE_JWT_SECRETS, settings, trust_link_secret_problem
from api.core.database import TenantScopeMiddleware, engine, reflect_schema, tenant_scope
from api.core.logging import configure_logging, logger
from api.version import __version__
from api.routers import (activity, answer_library, assessments, auth, dashboard, documents,
                         evidence, frameworks, library, lookups, notifications, org, people,
                         policies, registers, roles, signing, tasks, templates, trust_center,
                         access_reviews, policy_templates, soa, training, api_tokens, webhooks)
from api.routers import risk_assessment


def _check_jwt_secret(secret: str) -> None:
    """Refuse to start without a real JWT secret (issue #23).

    Every session, guest-auditor and magic-link token is signed with it, so a known value lets
    anyone mint a token for any user in any tenant. Never echo the value in the error.
    """
    value = (secret or "").strip()
    if value and value not in INSECURE_JWT_SECRETS:
        return
    problem = "empty" if not value else "a public placeholder from this repo"
    raise RuntimeError(
        f"JWT_SECRET is {problem}, so the API will not start.\n"
        "  Set a real secret in the API env file (.env locally, _docker/env/api.env in Docker):\n"
        "    JWT_SECRET=$(openssl rand -hex 32)"
    )


def _preflight() -> None:
    """Fail fast with an actionable message if Postgres isn't reachable/seeded."""
    try:
        with engine.connect() as conn:
            seeded = conn.execute(text(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables "
                "WHERE table_schema='public' AND table_name='tenants')")).scalar()
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(
            f"Cannot reach PostgreSQL at {engine.url.render_as_string(hide_password=True)} "
            f"({e.__class__.__name__}).\n"
            "  Start it with:  docker compose up -d   (host port 5434)"
        ) from e
    if not seeded:
        raise RuntimeError(
            "PostgreSQL is up but the schema is missing.\n"
            "  Run:  .venv/bin/python scripts/init_db.py --force"
        )
    _check_schema_drift()
    _check_rls_posture()


def _check_rls_posture() -> None:
    """Refuse to serve tenant data unless RLS is actually in force (issue #25).

    A table owner, a superuser or a BYPASSRLS role sees every tenant's rows whatever the policies
    say, so the API must not run as one. A tenant table without RLS is refused for the same reason.
    """
    with engine.connect() as conn:
        role = conn.execute(text(
            "SELECT rolsuper OR rolbypassrls AS bypass FROM pg_roles WHERE rolname = current_user"
        )).scalar()
        owned = conn.execute(text(
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' "
            "AND tableowner = current_user")).scalar()
        unprotected = [r[0] for r in conn.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' "
            "WHERE n.nspname = 'public' AND c.relkind = 'r' AND NOT c.relrowsecurity"))]
        owner_rights_views = [r[0] for r in conn.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind = 'v' AND c.relname = ANY(:v) "
            "AND NOT coalesce('security_invoker=true' = ANY(c.reloptions), false) ORDER BY 1"),
            {"v": [v for v, _fix in _INVOKER_VIEWS]})]
    who = f"{engine.url.username!r}"
    if role:
        raise RuntimeError(
            f"The API is connected as {who}, which is a superuser or BYPASSRLS role, so "
            "row-level security does not apply to it.\n"
            "  Point DATABASE_URL at the app_rw role (db/migrations/25-row-level-security.sql).")
    if owned:
        raise RuntimeError(
            f"The API is connected as {who}, which owns {owned} public table(s). Table owners "
            "bypass row-level security.\n"
            "  Point DATABASE_URL at the app_rw role (db/migrations/25-row-level-security.sql); "
            "keep the owner in DATABASE_OWNER_URL for scripts.")
    if unprotected:
        raise RuntimeError(
            "These tenant tables have no row-level security: " + ", ".join(unprotected) + ".\n"
            "  Re-run db/migrations/25-row-level-security.sql (after the table-creating migrations) or rebuild with scripts/init_db.py.")
    if owner_rights_views:
        by_fix: dict[str, list[str]] = {}
        for v, fix in _INVOKER_VIEWS:
            if v in owner_rights_views:
                by_fix.setdefault(fix, []).append(v)
        fixes = "\n".join(f"  {', '.join(vs)}: {fix}" for fix, vs in by_fix.items())
        raise RuntimeError(
            "These views read their tables as the view owner, so row-level security does not "
            "apply and every tenant's rows are visible through them: "
            + ", ".join(owner_rights_views) + ".\n" + fixes)


#: Views that must be `security_invoker` (issues #48, #55). A plain view reads its tables as
#: the view's owner, who is exempt from RLS, so app_rw would see every tenant through it.
#: tests/test_view_security_invoker.py fails if a view in db/schema.sql is missing here.
_MIG_55 = "psql -f db/migrations/55-view-security-invoker.sql (as the owner)"
_INVOKER_VIEWS: list[tuple[str, str]] = [
    ("v_evidence_freshness", "psql -f db/migrations/48-evidence-freshness-view.sql (as the owner)"),
    ("v_activity_chain_breaks", _MIG_55),
    ("v_people_effective_state", _MIG_55),
    ("v_evidence_gaps", _MIG_55),
    ("v_document_expected_signers", _MIG_55),
    ("v_document_coverage", _MIG_55),
    ("v_document_missing_signature_rows", _MIG_55),
    ("v_generated_document_drift", _MIG_55),
    ("v_soa_reason_for_inclusion", _MIG_55),
    ("v_assessment_findings", _MIG_55),
    ("v_work_queue", _MIG_55),
]


#: Columns this codebase reads or writes that arrived AFTER a table first existed, and the
#: hand-run SQL that adds each one. There is no Alembic here — `db/schema.sql` is the source of
#: truth and long-lived databases are migrated by hand (see docs/phase6) — so a dev or staging
#: database silently runs a schema older than the code.
#:
#: The failure mode without this check is genuinely bad: SQLAlchemy reflects the LIVE schema at
#: startup, so a missing column is not noticed at boot. It surfaces later as
#: `CompileError: Unconsumed column names: purpose` — a 500 on one route, in a stack trace that
#: names SQLAlchemy's compiler and not the actual problem. P6-S5 shipped exactly that.
#:
#: Add a line here in the same commit as any `ALTER TABLE` in the docs.
#: Pre-tenant lookup functions the API calls (issue #25): checked by name, hint is the file to run.
_REQUIRED_FUNCTIONS: list[tuple[str, str]] = [
    ("auth_memberships", "db/migrations/25-row-level-security.sql"),
    ("signing_token_tenant", "db/migrations/25-row-level-security.sql"),
    ("invite_token_tenant", "db/migrations/25-row-level-security.sql"),
    ("api_token_tenant", "db/migrations/25-row-level-security.sql"),
    ("trust_center_tenant", "db/migrations/33-trust-center.sql"),
    ("trust_access_tenant", "db/migrations/33-trust-center.sql"),
    ("trust_center_any_published", "db/migrations/33-trust-center.sql"),
]

_REQUIRED_COLUMNS: list[tuple[str, str, str]] = [
    ("tenants", "logo_file_id",
     "ALTER TABLE tenants ADD COLUMN IF NOT EXISTS logo_file_id text;"),
    ("files", "purpose",
     "ALTER TABLE files ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT 'GENERIC';"),
    # A table, not a column: checked by its key column. Hint is the file to run by hand.
    ("task_run_evidence", "task_run_id",
     "-- create the table by hand: psql -f db/migrations/20-task-run-evidence.sql"),
    ("email_deliveries", "dedupe_key",
     "-- create the table by hand: psql -f db/migrations/26-email-deliveries.sql"),
    ("api_tokens", "token_prefix",
     "-- create the tables by hand: psql -f db/migrations/27-api-tokens.sql"),
    ("api_token_permissions", "token_id",
     "-- create the tables by hand: psql -f db/migrations/27-api-tokens.sql"),
    ("webhook_endpoints", "signing_secret",
     "-- create the tables by hand: psql -f db/migrations/30-outbound-webhooks.sql"),
    ("answer_library_entries", "question_norm",
     "-- create the tables by hand: psql -f db/migrations/28-answer-library.sql"),
    ("answer_library_controls", "entry_id",
     "-- create the tables by hand: psql -f db/migrations/28-answer-library.sql"),
    ("answer_library_evidence", "entry_id",
     "-- create the tables by hand: psql -f db/migrations/28-answer-library.sql"),
    ("responses", "answer_library_entry_id",
     "-- add the column by hand: psql -f db/migrations/28-answer-library.sql"),
    ("trust_center", "show_certifications",
     "-- add the column by hand: psql -f db/migrations/33-trust-center.sql"),
    ("trust_center_document_access", "access_token_hash",
     "-- add the column by hand: psql -f db/migrations/33-trust-center.sql"),
    ("documents", "template_source_key",
     "-- add the columns by hand: psql -f db/migrations/29-policy-templates.sql"),
    ("documents", "created_from_document_id",
     "-- add the columns by hand: psql -f db/migrations/29-policy-templates.sql"),
    ("policy_template_clauses", "document_id",
     "-- create the table by hand: psql -f db/migrations/29-policy-templates.sql"),
    ("applicability_statements", "implementation_status",
     "-- add the columns by hand: psql -f db/migrations/29-policy-templates.sql"),
    ("statements_of_applicability", "last_exported_at",
     "-- add the columns by hand: psql -f db/migrations/29-policy-templates.sql"),
    *[(tbl, col, "-- add the columns by hand: psql -f db/migrations/31-training.sql")
      for tbl, col in (("trainings", "content_url"), ("trainings", "content_file_id"),
                       ("training_assignments", "completion_note"),
                       ("training_assignments", "completed_by_user_id"),
                       ("training_assignments", "waive_note"),
                       ("training_assignments", "assigned_by_user_id"))],
    ("access_review_campaigns", "due_at",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    ("access_review_campaigns", "owner_person_id",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    ("access_review_entries", "account_name",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    ("access_review_entries", "revocation_actioned_at",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    ("access_review_entries", "revocation_actioned_by_person_id",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    ("access_review_entries", "revocation_note",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    ("access_review_decisions", "seq",
     "-- add the columns by hand: psql -f db/migrations/32-access-reviews.sql"),
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/68-certificates-licenses.sql")
      for tbl, col in (("certificates_licenses", "renewed_by_id"),
                       ("certificate_assets", "asset_id"),
                       ("certificate_data_items", "data_item_id"),
                       ("certificate_expiry_marks", "threshold_days"))],
    *[(tbl, col, "-- add the columns and tables by hand: psql -f db/migrations/66-risk-assessment.sql")
      for tbl, col in (("risks", "approval_status"), ("risks", "submitted_by_user_id"),
                       ("risks", "approved_by_user_id"), ("risks", "approval_comment"),
                       ("risks", "review_frequency_months"), ("risks", "last_reviewed_at"),
                       ("risks", "review_reminded_for"),
                       ("risk_methodologies", "appetite_max_score"),
                       ("risk_scale_levels", "label"), ("risk_bands", "colour"),
                       ("risk_treatment_actions", "overdue_notified_at"),
                       ("risk_reviews", "actions_snapshot"), ("risk_approval_events", "seq"))],
    # [1.4.0 #67 columns]
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/67-cyber-calendar.sql")
      for tbl, col in (("calendar_activities", "activity_type"),
                       ("calendar_occurrences", "rescheduled_from"),
                       ("calendar_occurrences", "overdue_notified_at"))],
    # [1.4.0 #36 columns] one sentinel per new table.
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/36-integrations.sql")
      for tbl, col in (("connectors", "credentials_key_id"), ("connector_syncs", "lease_until"),
                       ("connector_sync_errors", "kind"), ("connector_objects", "content_sha256"),
                       ("evidence_sources", "evidence_key"),
                       ("connector_evidence_snapshots", "content_sha256"),
                       ("integration_hosts", "ip_addresses"),
                       ("host_check_results", "first_failed_at"))],
    # [1.4.0 #56 columns]
    ("agent_enrollments", "download_token_hash",
     "-- create the table by hand: psql -f db/migrations/56-fleet-agent.sql"),
    # [1.4.0 #69 columns] one sentinel per new table.
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/69-vulnerability-management.sql")
      for tbl, col in (("vuln_sla_policies", "days"), ("vuln_scan_targets", "approved_by_user_id"),
                       ("vuln_scan_schedules", "next_run_at"), ("vuln_schedule_targets", "target_id"),
                       ("vuln_scans", "scope_key"), ("vuln_scan_scope", "target_id"),
                       ("vulnerabilities", "decision_note"),
                       ("vulnerability_occurrences", "raw_excerpt"),
                       ("vulnerability_controls", "control_id"),
                       ("vulnerability_findings", "finding_id"), ("vulnerability_risks", "risk_id"),
                       ("vulnerability_tasks", "task_id"), ("vulnerability_evidence", "kind"),
                       ("vulnerability_sla_marks", "notified_at"))],
    # [1.4.0 #37 columns] one sentinel per new table.
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/37-control-tests.sql")
      for tbl, col in (("control_tests", "count_error_as_drift"),
                       ("control_test_controls", "control_id"),
                       ("control_test_exceptions", "revoked_by_user_id"),
                       ("control_test_runs", "suppressed_by_exception_id"),
                       ("control_test_findings", "last_failing_run_id"))],
    # [1.5.0 #34 columns]
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/34-privacy-ropa-dpia-dsr.sql")
      for tbl, col in (("privacy_deadline_policies", "reminder_days_before"),
                       ("processing_activities", "dpia_required"),
                       ("processing_activity_data_items", "data_item_id"),
                       ("processing_activity_third_parties", "role"),
                       ("dpias", "content_sha256"), ("dpia_answers", "question_key"),
                       ("dpia_evidence", "evidence_id"), ("dpia_risks", "risk_id"),
                       ("dpia_findings", "finding_id"), ("rights_requests", "extended_due_at"),
                       ("rights_request_events", "to_status"),
                       ("rights_request_evidence", "evidence_id"),
                       ("rights_request_deadline_marks", "threshold_days"))],
    # [1.5.0 #35 columns] one sentinel per new table.
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/35-vendor-assessments.sql")
      for tbl, col in (("vendor_questionnaire_templates", "scoring_config"),
                       ("vendor_questionnaire_template_items", "fail_values"),
                       ("vendor_profiles", "tier_override"),
                       ("vendor_questionnaires", "token_hash"),
                       ("vendor_questionnaire_answers", "is_failed"),
                       ("vendor_questionnaire_files", "uploaded_by"),
                       ("vendor_questionnaire_findings", "finding_id"),
                       ("vendor_assessment_tasks", "kind"),
                       ("vendor_reassessment_marks", "threshold_days"))],
    # [1.6.0 #96 columns]
    *[(tbl, col, "-- add the columns by hand: psql -f db/migrations/96-agent-relay-transport.sql")
      for tbl, col in (("agent_enrollments", "transport"), ("agent_enrollments", "fleet_url"),
                       ("agent_enrollments", "ca_mode"), ("agent_enrollments", "ca_sha256"))],
    # [1.6.0 #91 columns]
    ("calendar_events", "all_day",
     "-- create the table by hand: psql -f db/migrations/91-cyber-calendar-events.sql"),
    # [1.6.0 #86 columns]
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/86-isms-scope-profile.sql")
      for tbl, col in (("scope_profiles", "facts"), ("scope_premises", "in_isms_scope"),
                       ("scope_profile_revisions", "revision_no"),
                       ("scope_applicability_rules", "condition"),
                       ("soa_proposals", "profile_revision_id"),
                       ("soa_proposal_items", "decision"), ("scope_presets", "rule_overrides"))],
    # [1.6.0 #85 columns]
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/85-access-register.sql")
      for tbl, col in (("applications", "privileged_roles"),
                       ("application_access_grants", "privilege_level"),
                       ("application_access_events", "access_review_entry_id"),
                       ("application_access_review_links", "grant_id"))],
    # [1.6.0 #87 columns]
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/87-network-diagrams.sql")
      for tbl, col in (("document_version_snapshots", "content_sha256"),
                       ("document_version_labels", "label"),
                       ("asset_documents", "asset_id"),
                       ("soa_clause_documents", "clause_id"))],
    # [1.6.0 #93 columns]
    *[(tbl, col, "-- add the columns by hand: psql -f db/migrations/93-vapt-custom-scope.sql")
      for tbl, col in (("vuln_scans", "scope_digest"), ("vuln_scan_schedules", "scope"))],
    # [1.6.0 #97 columns]
    ("integration_hosts", "host_kind_override",
     "-- add the column by hand: psql -f db/migrations/97-servers-polish.sql"),
    # [1.6.0 #95 columns]
    *[(tbl, col, "-- add the columns and table by hand: psql -f db/migrations/95-vapt-context-severity.sql")
      for tbl, col in (("vulnerabilities", "scanner_severity"), ("vuln_severity_rules", "conditions"),
                       ("vuln_scan_targets", "exposure"))],
    # [1.6.0 #92 columns]
    *[(tbl, col, "-- create the tables by hand: psql -f db/migrations/92-custom-fleet-checks.sql")
      for tbl, col in (("custom_host_checks", "fleet_sync_error"),
                       ("custom_host_check_versions", "query_sha256"),
                       ("control_test_evidence", "evidence_id"))],
]


#: Views in db/schema.sql that select `alias.*` from a table, with the fix for each (issue #48).
#: Postgres expands `*` once, when the view is created, so a column added to the table later
#: never reaches the view unless the view is rebuilt. tests/test_evidence_freshness_view.py
#: fails if a `*` view in db/schema.sql is missing here.
_STAR_VIEWS: list[tuple[str, str, str]] = [
    ("v_evidence_freshness", "evidence",
     "psql -f db/migrations/48-evidence-freshness-view.sql"),
    ("v_people_effective_state", "people",
     "-- rebuild it: DROP VIEW, then its CREATE VIEW from db/schema.sql"),
    ("v_assessment_findings", "findings",
     "-- rebuild it: DROP VIEW, then its CREATE VIEW from db/schema.sql"),
]


def _lagging_star_views(present: set[tuple[str, str]]) -> list[tuple[str, list[str], str]]:
    """`(view, base columns the view lacks, fix)` for each `*` view behind its table."""
    out = []
    for view, base, fix in _STAR_VIEWS:
        missing = sorted(col for tbl, col in present
                         if tbl == base and (view, col) not in present)
        if missing and any(tbl == view for tbl, _c in present):
            out.append((view, missing, fix))
    return out


def _check_schema_drift() -> None:
    """Refuse to start against a database older than the code, and say how to fix it."""
    with engine.connect() as conn:
        present = {(r[0], r[1]) for r in conn.execute(text(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema='public'"))}
    with engine.connect() as conn:
        missing_fns = [name for name, _hint in _REQUIRED_FUNCTIONS
                       if conn.execute(text("SELECT to_regproc(:n)"),
                                       {"n": name}).scalar() is None]
    if missing_fns:
        hints = sorted({hint for name, hint in _REQUIRED_FUNCTIONS if name in missing_fns})
        raise RuntimeError(
            f"The database is missing functions this build needs: {', '.join(missing_fns)}.\n"
            f"  Apply {' and '.join(hints)} (as the owner).")
    missing = [(tbl, col, sql) for tbl, col, sql in _REQUIRED_COLUMNS
               if (tbl, col) not in present]
    if missing:
        # dict.fromkeys: several columns can share one fix (a whole migration file); say it once.
        lines = "\n".join(dict.fromkeys(f"  {sql}" for _t, _c, sql in missing))
        cols = ", ".join(f"{tbl}.{col}" for tbl, col, _s in missing)
        raise RuntimeError(
            f"The database is missing columns this build needs: {cols}.\n"
            f"Apply them (psql, or scripts/init_db.py --force to rebuild from scratch):\n"
            f"{lines}"
        )
    lagging = _lagging_star_views(present)
    if lagging:
        lines = "\n".join(f"  {view} lacks {', '.join(cols)}. Fix: {fix}"
                          for view, cols, fix in lagging)
        raise RuntimeError(
            "These views were created before columns were added to their tables, so they "
            "do not show them (as the schema owner):\n" + lines)


def _check_trust_link_secret(conn=None) -> None:
    """Refuse to start while a trust page is published without a usable TRUST_LINK_SECRET (#33).

    Its public document links are keyed by that secret alone (never JWT_SECRET), so the page
    could not serve them. With nothing published, start and say why publishing is unavailable.
    Never echo the value. `conn` lets a test look at the database inside its own transaction.
    """
    problem = trust_link_secret_problem(settings.trust_link_secret, settings.jwt_secret)
    if not problem:
        return
    query = text("SELECT trust_center_any_published()")
    if conn is not None:
        published = conn.execute(query).scalar()
    else:
        with engine.connect() as c:
            published = c.execute(query).scalar()
    if published:
        raise RuntimeError(
            f"TRUST_LINK_SECRET is {problem}, but a trust page is published, so the API will not "
            "start.\n"
            "  Set a dedicated secret (32+ random characters, not JWT_SECRET) in the API env file\n"
            "  (.env locally, _docker/env/api.env in Docker):\n"
            "    TRUST_LINK_SECRET=$(openssl rand -hex 32)\n"
            "  Keep it stable: changing it changes every public document link.")
    logger.warning(f"TRUST_LINK_SECRET is {problem}: trust pages can be edited but not published, "
                   "and the public trust routes answer 404 until it is set.")


def _check_integrations_key(tenant_ids: list[str] | None = None) -> None:
    """Refuse to start if a stored connector credential cannot be decrypted (#36).

    Each row records the id of the key that sealed it. If that key is neither
    INTEGRATIONS_SECRET_KEY nor one of INTEGRATIONS_OLD_SECRET_KEYS, every sync of that
    connection would fail, and a later "fix" by re-entering credentials would hide that the key
    was lost. Walks tenants one scope at a time (tenants is not RLS-protected), like the
    scheduler, so no definer function is needed. Never echoes a key; key ids are hash prefixes.
    `tenant_ids` lets a test look at its own organisations only.
    """
    from api.integrations import crypto
    problem = crypto.key_problem()
    known = crypto.known_key_ids()
    if tenant_ids is None:
        with engine.connect() as conn:
            tenant_ids = list(conn.execute(text("SELECT id FROM tenants")).scalars())
    stored: dict[str, int] = {}
    connections = 0
    for tid in tenant_ids:
        with tenant_scope(tid), engine.connect() as conn:
            for key_id, n in conn.execute(text(
                    "SELECT credentials_key_id, count(*) FROM connectors "
                    "WHERE tenant_id = :t GROUP BY credentials_key_id"), {"t": tid}):
                connections += n
                if key_id:
                    stored[key_id] = stored.get(key_id, 0) + n
    unknown = sorted(k for k in stored if k not in known)
    if unknown:
        n = sum(stored[k] for k in unknown)
        raise RuntimeError(
            f"{n} integration connection(s) hold credentials encrypted with a key this server "
            f"does not have (key id {', '.join(unknown)}), so the API will not start.\n"
            "  Set INTEGRATIONS_SECRET_KEY back to that key, or keep it in "
            "INTEGRATIONS_OLD_SECRET_KEYS (comma-separated) after rotating.\n"
            "  Generate a new key with:  openssl rand -base64 32")
    if problem:
        logger.warning(f"INTEGRATIONS_SECRET_KEY is {problem}: integrations can be browsed but "
                       f"not connected ({connections} connection(s) exist).")


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    _check_jwt_secret(settings.jwt_secret)
    _preflight()
    _check_trust_link_secret()
    _check_integrations_key()                 # [1.4.0 #36 startup check]
    reflect_schema()
    from api.core import mailer
    if not mailer.is_configured():
        logger.info("Outbound email is disabled (SMTP_HOST not set). Actions still succeed; "
                    "no reminder or approval mail is sent.")
    scheduler = None
    if settings.scheduler_enabled:
        from apscheduler.schedulers.background import BackgroundScheduler
        from api.core.webhooks import flush_due_deliveries
        from api.domain.tasks_engine import run_maintenance
        run_maintenance()  # catch up on boot
        scheduler = BackgroundScheduler(daemon=True)
        scheduler.add_job(run_maintenance, "interval",
                          minutes=settings.scheduler_interval_minutes)
        scheduler.add_job(flush_due_deliveries, "interval",
                          seconds=settings.webhook_flush_seconds, max_instances=1)
        from api.jobs import register_all; register_all(scheduler)  # noqa: E702 — one line: the shared 1.4.0 jobs slot
        scheduler.start()
    yield
    if scheduler:
        scheduler.shutdown(wait=False)
    engine.dispose()


app = FastAPI(
    title="Auditrail API",
    description="Compliance & audit portal backend — powered by SR",
    version=__version__,
    lifespan=lifespan,
)

# Gives each request its own tenant scope for RLS (api/core/database.py). Must wrap everything.
app.add_middleware(TenantScopeMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Password-Change-Required", "X-Unread-Count"],
)

# Auth router stays open (login must be reachable). Everything else is
# default-deny: no valid token, no data. Role checks layer on inside routers.
app.include_router(auth.router, prefix="/api")

# These routers inject the principal per-endpoint (tenant scoping); templates
# is protected at the router level. All are default-deny either way.
app.include_router(library.router, prefix="/api")
app.include_router(frameworks.router, prefix="/api")
app.include_router(org.router, prefix="/api")
app.include_router(evidence.router, prefix="/api")
app.include_router(policies.router, prefix="/api")
app.include_router(assessments.router, prefix="/api")
app.include_router(answer_library.router, prefix="/api")
app.include_router(answer_library.assessment_router, prefix="/api")
app.include_router(people.router, prefix="/api")
app.include_router(access_reviews.router, prefix="/api")
app.include_router(documents.router, prefix="/api")
app.include_router(policy_templates.router, prefix="/api")
app.include_router(policy_templates.documents_router, prefix="/api")
app.include_router(soa.router, prefix="/api")
app.include_router(registers.router, prefix="/api")
app.include_router(tasks.router, prefix="/api")
app.include_router(training.router, prefix="/api")
app.include_router(dashboard.router, prefix="/api")
app.include_router(activity.router, prefix="/api")
app.include_router(notifications.router, prefix="/api")
app.include_router(templates.router, prefix="/api")
app.include_router(roles.router, prefix="/api")
app.include_router(lookups.router, prefix="/api")
app.include_router(api_tokens.router, prefix="/api")
app.include_router(webhooks.router, prefix="/api")
app.include_router(trust_center.router, prefix="/api")
# [1.4.0 #66] Aggregates live under /risk-assessment, not /risks: registers.router is mounted
# first and its GET /risks/{risk_id} would capture /risks/heatmap. The per-risk governance
# routes (/risks/{id}/reviews ...) have a second segment, so they cannot be shadowed.
app.include_router(risk_assessment.router, prefix="/api")
app.include_router(risk_assessment.risks_router, prefix="/api")

# [1.4.0 #68] certificates, licences and subscriptions
from api.routers import certificates  # noqa: E402
app.include_router(certificates.router, prefix="/api")

# [1.4.0 #67 router] the annual compliance calendar, inside Tasks.
from api.routers import compliance_calendar  # noqa: E402
app.include_router(compliance_calendar.router, prefix="/api")

# [1.4.0 #36 router] Integrations: connectors, sync history, collected evidence.
from api.routers import connectors  # noqa: E402
app.include_router(connectors.router, prefix="/api")

# [1.4.0 #56 router] Security → Servers: inventory, enrolment packages, posture reports.
from api.routers import servers  # noqa: E402
app.include_router(servers.router, prefix="/api")
# [1.4.0 #69 router] vulnerability management (Security) and the org-wide findings register.
from api.routers import findings, vulnerabilities  # noqa: E402
app.include_router(vulnerabilities.router, prefix="/api")
app.include_router(findings.router, prefix="/api")

# [1.4.0 #37 router] Compliance → Control tests: automated checks, drift, exceptions.
from api.routers import control_tests  # noqa: E402
app.include_router(control_tests.router, prefix="/api")

# [1.5.0 #34 router]
from api.routers import privacy  # noqa: E402
app.include_router(privacy.router, prefix="/api")

# [1.5.0 #35 routers] Vendor assessments. `router` holds only /third-parties/{tp_id}/<3+ segments>
# paths (registers' GET /third-parties/{tp_id} would capture a 2-segment one); aggregates live on
# /vendor-assessments.
from api.routers import vendor_assessments  # noqa: E402
app.include_router(vendor_assessments.router, prefix="/api")
app.include_router(vendor_assessments.agg_router, prefix="/api")

# [1.6.0 #91 router]
# Cyber Calendar: the merged feed, custom events and the ICS export.
from api.routers import cyber_calendar  # noqa: E402
app.include_router(cyber_calendar.router, prefix="/api")

# [1.6.0 #86 router]
from api.routers import scope  # noqa: E402
app.include_router(scope.router, prefix="/api")

# [1.6.0 #85 router]
# Its own prefix, not under /access-reviews (whose /{campaign_id} would capture static words).
from api.routers import access_register  # noqa: E402
app.include_router(access_register.router, prefix="/api")

# PUBLIC, unauthenticated: the attestation magic link. Safe by construction — every
# row is derived from the token (see api/routers/signing.py). Mounted under /api so the
# SPA's Vite proxy reaches it; the user-facing link is the SPA page /sign/{token}.
app.include_router(signing.router, prefix="/api")

# PUBLIC, unauthenticated: the trust page /trust/{slug} (#33). Every route resolves the tenant
# from the published slug or the access-token hash before it reads anything.
app.include_router(trust_center.public_router, prefix="/api")

# [1.4.0 #56] PUBLIC, unauthenticated: the LAN installer for the auditrail-agent. Every route
# binds the tenant named in the link, then finds the token hash under RLS (agent_public.py).
from api.routers import agent_public  # noqa: E402
app.include_router(agent_public.public_router, prefix="/api")

# [1.5.0 #35 public router] PUBLIC, unauthenticated: the vendor questionnaire form. Same shape as
# the agent installer: tenant id in the URL, sha256(token) looked up under RLS.
from api.routers import vendor_public  # noqa: E402
app.include_router(vendor_public.public_router, prefix="/api")

# [1.6.0 #96 relay] PUBLIC, unauthenticated: Fleet agent paths only (api/domain/agent_paths.py).
from api.routers import agent_relay  # noqa: E402
app.include_router(agent_relay.router, prefix="/api")


# Test-only hooks for the browser suite — states a browser cannot reach (e.g. a password
# that is 30 days old). Off unless E2E_TEST_HOOKS=1, which only playwright.config.ts sets.
if os.environ.get("E2E_TEST_HOOKS") == "1":
    from api.routers import e2e_hooks
    app.include_router(e2e_hooks.router, prefix="/api")
    logger.info("E2E_TEST_HOOKS enabled — /api/e2e/* is mounted. Never enable this in production.")


@app.get("/")
def root():
    return {"status": "ok", "service": "Auditrail API", "version": __version__}
