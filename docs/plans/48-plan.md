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

## Rollout

Apply to: my DB (done twice), KIAM copy (verification only, twice). Production (CloudPay, KIAM)
is for Sumit/SR Infra at the 1.2.0 deploy, as the owner role (`audit` on CloudPay, `postgres` on
KIAM). `audit_rail_e2e` and dev DBs are not touched by me (not mine on this box).
