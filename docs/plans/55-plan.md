# #55 — `security_invoker` on the 10 remaining tenant views

Branch `55-view-security-invoker` (from `origin/staging` 4ca5360). PR base: `staging`.
Source: issue #55 and Sumit's approach comment (binding), release plan `docs/ref-1.3.0/PLAN.md`
section "#55" and deploy note in section 3 ("migrations are hand-run, as the owner, before the
new API starts: 55, 29, 31, 33 …").

## Problem

A plain Postgres view reads its tables with the rights of the view's **owner**. The owner is
exempt from row-level security (RLS is ENABLE, not FORCE — migration 25 relies on that for its
definer functions), so `app_rw` sees every tenant's rows through such a view, even with no
tenant scope set. 1.2.0 fixed `v_evidence_freshness` (#48) and added `_check_rls_posture()`,
whose `_INVOKER_VIEWS` list holds only that one view. These 10 still run as their owner:

`v_activity_chain_breaks`, `v_people_effective_state`, `v_evidence_gaps`,
`v_document_expected_signers`, `v_document_coverage`, `v_document_missing_signature_rows`,
`v_generated_document_drift`, `v_soa_reason_for_inclusion`, `v_assessment_findings`,
`v_work_queue`.

The API reads three of them today (`api/routers/documents.py`: `_audience_targets` joins
`v_people_effective_state`; `coverage()` reads `v_document_coverage` and
`v_document_expected_signers`), always with an explicit tenant/version filter, so no leak
reaches a user today — but one forgotten `WHERE` would. #29 (SoA) and #31 (training rows in
`v_work_queue`) will build on views in this list.

Dependency chain: `v_document_expected_signers` → `v_people_effective_state`;
`v_document_coverage` and `v_document_missing_signature_rows` → `v_document_expected_signers`.
With `security_invoker`, a view referenced by another view is checked as the *caller* of the
outer view, so all four must flip together (they do: one migration, one transaction).

## Decisions

1. **`db/migrations/55-view-security-invoker.sql`** — one `DO` block (atomic under plain
   `psql -f`):
   - refuses on PostgreSQL < 15 (`server_version_num < 150000`), changing nothing;
   - refuses, changing nothing, if any of the 10 views is missing (names them, says to load
     the view from `db/schema.sql`) — a silent skip would leave the boot check blind to it;
   - `ALTER VIEW public.<v> SET (security_invoker = true)` for each of the 10. ALTER keeps the
     definition, column list, owner, ACL, other options and dependent views; it is a no-op when
     the option is already set, so a second run changes nothing and prints no NOTICE.
   - Run as the schema owner (ALTER VIEW needs ownership), before the new API starts.
   - Header carries the read-only verification query for SR Infra.
   - `v_evidence_freshness` is not touched (migration 48 owns it); the boot check covers it.
2. **`db/schema.sql`** — `WITH (security_invoker = true)` on each of the 10 `CREATE VIEW`s, with
   one comment above the VIEWS section explaining why (instead of repeating it per view).
3. **`api/main.py`** — `_INVOKER_VIEWS` lists all 11 views (10 → migration 55, plus
   `v_evidence_freshness` → migration 48). `_check_rls_posture()` is unchanged in logic: it
   refuses to boot, naming each view without the option and the migration that fixes it.
4. **No API or UI change.** Scoped reads must return exactly what they returned before.

## Out of scope

- Rebuilding `*` views that lag their tables (`_STAR_VIEWS` already covers that).
- `FORCE ROW LEVEL SECURITY` (would break migration 25's definer functions).
- Production: SR Infra runs the migration at the 1.3.0 deploy; I only write the SQL.

## Test plan

### pytest — `tests/test_view_security_invoker.py` (new)

- **Coverage guard**: the set of `CREATE VIEW` names parsed from `db/schema.sql` equals the
  names in `_INVOKER_VIEWS` — fails if a future view is added without the list. Also: every
  `CREATE VIEW` in `db/schema.sql` carries `WITH (security_invoker = true)`, and every view in
  the migration list exists in `db/schema.sql`.
- **Fresh DB**: all 11 views have `reloptions = {security_invoker=true}`.
- **Per-view isolation, all 10 views** (parametrised): two signed-up tenants A and B, each with
  fixture rows that make every view return ≥1 row (person, published document with an
  ALL_EMPLOYEES audience and no signature rows, generated document, control + requirement with
  no evidence, framework + clause + SoA, assessment + finding, requested evidence for the queue,
  a tampered activity-log row for the chain-break view, restored afterwards). As `app_rw`:
  scoped to A → only A's rows and the same count the owner gets with `WHERE tenant_id = A`;
  same for B; no scope → 0 rows.
- **Leak reproduced, then fixed by the migration** (committed, restored in `finally`): `RESET
  (security_invoker)` on the 10 views → unscoped `app_rw` sees rows of ≥2 tenants through each;
  `_check_rls_posture()` refuses naming all 10 and migration 55. Apply the migration twice → no
  NOTICEs, 0 unscoped rows, boot check passes.
- **Boot refuses for any single view** (parametrised over all 11): reset one view's option →
  `_check_rls_posture()` raises naming exactly that view and its migration.
- **Fresh vs upgraded**: snapshot (columns + types, reloptions, owner, ACL, `pg_get_viewdef`,
  dependent views) of all 11 views on the fresh DB; reset to the pre-1.3.0 state; run the
  migration; snapshot equals the fresh one.
- **Migration refuses on PG < 15**: run the migration text with the version threshold raised
  above the server's → raises the "needs PostgreSQL 15" error and changes nothing. Missing-view
  refusal: in a rolled-back transaction, drop one leaf view → migration raises naming it.
- **Existing tests still pass**: document coverage (`test_attestation.py`, `test_documents.py`)
  and people (`test_people*.py`) — via the full suite.

### Upgrade test on the KIAM copy (script, counts only — never pytest there)

Snapshot as above + per-view row counts as `app_rw` for every tenant (scoped) and unscoped;
run the migration twice as the owner with `psql -v ON_ERROR_STOP=1 -f`; snapshot again.
Expected: scoped counts identical before/after; unscoped counts → 0; schema snapshot equal to
my fresh DB's except `reloptions` before. Then boot the API against the copy on a spare port
(scheduler off, dead SMTP): refused before, starts after. Only counts are recorded.

### Playwright — `webui/e2e/74-view-security-invoker.standalone.spec.ts`

Smoke of the screens near these views, on two organisations of its own (A and B, each with
distinctive people/documents): documents coverage (A's coverage shows only A's people, counts
right), people list (only A's), dashboard work queue, controls/evidence gaps, assessments
findings, activity log — run as each role: super admin (org owner), admin/editor, viewer.
Plus an API check that org B's token cannot read A's document coverage.

### Manual test cases — `docs/testcases/55.md`, results at the bottom.

## Rollout

My DB: by the test suite and by hand (twice). KIAM copy: twice (verification). Production
(CloudPay, KIAM): SR Infra at the 1.3.0 deploy, as the owner role, **before** the new API starts
(otherwise the boot check refuses, as with 48). Merge order: #55 first; #29 and #31 rebase onto it.
