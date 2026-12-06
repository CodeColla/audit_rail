# #48 — Recreate `v_evidence_freshness` with `source_task_run_id` (finding B5)

Branch `48-evidence-freshness-view` (from `origin/staging` 33f2832). PR base: `staging`.

## Problem (confirmed on the KIAM copy, `sr_auditrail_test_v120_48_kiam`)

`v_evidence_freshness` is `SELECT e.*, <3 computed columns> FROM evidence e`. Postgres expands
`e.*` when the view is created, so a column added to `evidence` later never reaches the view.
`evidence.source_task_run_id` arrived in 1.0.5 (400d5e8, 27 Aug 2026) with no migration file;
the KIAM database got it by a hand `ALTER TABLE` (it is the LAST column of `evidence` there,
attnum 20) and the view was never rebuilt.

| | `evidence` has `source_task_run_id` | view has it |
|---|---|---|
| my DB (staging copy) | yes (schema.sql order) | yes |
| KIAM copy | yes (last column) | **no** |

The other two `x.*` views in `db/schema.sql` (`v_people_effective_state` over `people`,
`v_assessment_findings` over `findings`) do not lag on either database.

## Why plain `CREATE OR REPLACE VIEW` is not enough

`CREATE OR REPLACE VIEW` may only append columns at the end. On KIAM the new column falls
before `days_to_expiry`, so it fails (tested on the KIAM copy inside a rolled-back
transaction):

    ERROR:  cannot change name of view column "days_to_expiry" to "source_task_run_id"

So the migration drops and recreates the view.

## Decisions

1. **`db/migrations/48-evidence-freshness-view.sql`**: one `DO` block (atomic however it is run:
   `psql -f`, `psql -1 -f`, or the test helper statement by statement):
   - remember the view's owner, ACL and `reloptions`;
   - `DROP VIEW` (RESTRICT: refuses if anything ever depends on it — nothing does today);
   - `CREATE VIEW` with the exact definition from `db/schema.sql`;
   - restore owner (or, if the view was missing, the owner of `evidence` — what a fresh load
     gives), restore options, and replace the ACL with the saved one (REVOKE what the creator's
     default privileges added, GRANT what was there). If the view was missing, grant
     `SELECT, INSERT, UPDATE, DELETE` to `app_rw` like migration 25 does (fresh-DB parity).
   - Always rebuilds (no "skip if equal" branch): simpler, also fixes any definition drift, and
     rerunning is harmless. No `IF EXISTS` on missing objects → no NOTICEs on any run.
   - Run as the schema owner or a superuser, like every other migration.
   - `db/schema.sql` stays the source of truth: the migration copies its definition, and a
     test asserts the two definitions agree.
2. **Boot check** in `api/main.py` `_check_schema_drift()`: a `_STAR_VIEWS` list of
   `(view, base table, fix hint)`. Every column of the base table must be a column of the view,
   else the API refuses to start, naming the missing columns and the migration to run. Cost:
   zero extra queries — it reuses the `information_schema.columns` set the check already loads.
3. **Tests** (`tests/test_evidence_freshness_view.py`):
   - fresh DB: view columns = `evidence` columns + 3 computed;
   - `_STAR_VIEWS` covers every `x.*` view in `db/schema.sql` (parsed), so a new star view can't
     be forgotten;
   - migration's view body == schema.sql's view body (normalised whitespace);
   - KIAM reproduction in a rolled-back transaction (drop the column, old view, re-add the column
     at the end): lag detected; migration fixes it; second run is a no-op with no NOTICEs;
     owner/ACL/options unchanged vs before;
   - committed probe column on `evidence`: `_check_schema_drift()` raises naming migration 48;
     after the migration it passes; cleanup restores the original state.
4. **Playwright standalone spec**: smoke of the evidence screens (list + freshness/expiry
   display) on a fresh signed-up org.
5. **CloudPay**: no CloudPay DB on this box; answer from the docs + read-only SQL for SR Infra.
6. No UI change. Not in scope: `security_invoker` on views (see open questions).

## Addendum (Sumit, same day): security fix in the same migration

Found while testing: as `app_rw` with NO tenant scope, `SELECT … FROM v_evidence_freshness`
returned 94 rows from 8 tenants on my DB (the `evidence` table itself returns 0). A plain view
reads its tables as the view's owner, and the owner is exempt from RLS. Sumit's decision:

- recreate the view `WITH (security_invoker = true)` in the same migration (and in
  `db/schema.sql`), so it reads `evidence` as the caller and the `tenant_isolation` policy applies;
- test: `app_rw` scoped to tenant A sees only A's rows, with no scope sees 0;
- call it out as a security fix in the PR.

Also done: the migration refuses on PostgreSQL < 15 (no `security_invoker` there; CloudPay is 16,
KIAM's version is not in the docs), other view options are kept, and `_check_rls_posture()`
refuses to start while `v_evidence_freshness` is not `security_invoker`. Full read/write testing
on the KIAM copy is allowed now (no mail; no real names/emails in anything committed).

Not done (out of scope, flagged in the PR): every other view in `db/schema.sql` has the same
owner-rights behaviour; as `app_rw` with no scope on my DB: `v_people_effective_state` 505 rows,
`v_work_queue` 4549, `v_document_expected_signers` 26, `v_document_coverage` 17,
`v_document_missing_signature_rows` 2, `v_assessment_findings` 1 (the rest returned 0 here but
are not protected either). The API does not read them today.

## Rollout

Apply to: my DB (done twice), KIAM copy (verification only, twice). Production (CloudPay, KIAM)
is for Sumit/SR Infra at the 1.2.0 deploy, as the owner role (`audit` on CloudPay, `postgres` on
KIAM). `audit_rail_e2e` and dev DBs are not touched by me (not mine on this box).

## Final summary

- **PR:** https://github.com/CodeColla/audit_rail/pull/51 (base `staging`, "Closes #48"). Not merged.
- **Commits:** `771cbe1` rebuild the view + boot check + tests + Playwright spec; `6f7e9f1` security fix
  (`security_invoker = true`, posture check, isolation tests). Plan and test cases are force-added
  in `docs/`. Authored as `Claude <noreply@anthropic.com>`: the clone has no git identity, and
  committing under Sumit's identity was blocked.
- **Security fix:** before it, `app_rw` with no tenant scope saw 94 rows from 8 tenants on the staging
  copy and 324 on the KIAM copy. After it, 0. Scoped to a tenant, `app_rw` sees only that tenant's
  rows.
- **B5:** on the KIAM copy the original drift was put back exactly, then the migration ran twice.
  Each run printed only `DO`, with no NOTICEs. After it the columns match schema.sql (as a set),
  owner and grants are kept, and options are `{security_invoker=true}`. A plain
  `CREATE OR REPLACE VIEW` fails there, which is why the migration drops and recreates the view.
- **Tests:**
  - full pytest 665 passed, 1 skipped (10 new);
  - `tsc --noEmit` clean;
  - Playwright `73-evidence-freshness.standalone.spec.ts` 4/4 on the own stack (18480/18481) and on
    the spare ports (18482/18483);
  - real API boots against my DB and the KIAM copy: refuses before the migration, starts after it;
  - `docs/testcases/48.md` TC-48-01…17 all PASS except TC-48-07 (CloudPay: not reachable from here).
- **Development link:** issue #48's linked branch `48-evidence-freshness-view` has PR #51
  associated, so the PR shows under Development through the branch. `closedByPullRequestsReferences`
  is empty (the base is not the default branch), and there is no public API to add one. Merging
  into `staging` will NOT auto-close #48. Link it as a closing PR in the UI if wanted, or close #48
  by hand when it reaches `main`.
- **Left for Sumit / SR Infra:**
  1. Run migration 48 as the owner on CloudPay and KIAM at the 1.2.0 deploy, before starting the API
     (the API refuses to start without it). Add it to the 1.2.0 checklist.
  2. Run the read-only CloudPay check in the PR body. Column drift there is likely but not
     confirmed; the owner-rights view (the leak) is certain on every pre-#48 database.
  3. Confirm KIAM runs PostgreSQL 15 or later.
  4. Decide on a follow-up issue to make every other view `security_invoker`. They show the same
     leak; `v_people_effective_state` showed 505 rows unscoped.
  5. Pre-existing: the dashboard counts task-completion uploads in "Evidence expiring" and the
     freshness KPI.
- **Local state:**
  - my DB was restored after pytest and has migration 48 applied;
  - the KIAM copy has migration 48 applied;
  - the dev stack is still running (UI 18480 / API 18481);
  - `vault/` holds untracked test uploads and was not committed;
  - dumps are in the session scratchpad (chmod 600).
