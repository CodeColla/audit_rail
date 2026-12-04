# #24 — Audit log CSV export: plan

Source: issue #24 (local draft `issue-drafts/06-audit-log-csv.md`; `gh` is not authenticated
in this session, so the draft body was used as the issue text).

Branch note: the ask said "based on staging", but no `staging` branch exists in this clone.
The branch `24-audit-log-csv-export` is based on `main` (f341750). Nothing here is pushed.

## Decisions

1. **No schema change, no migration file.** `activity_log` already has everything the export
   needs (`seq`, `actor_kind`, `prev_hash`, `entry_hash`). `db/schema.sql` and
   `db/migrations/` are untouched; `_REQUIRED_COLUMNS` in `api/main.py` is untouched.
2. **New router `api/routers/activity.py`**, registered in `api/main.py` after `dashboard`.
   - `GET /api/activity/actors` — distinct actors in the tenant (feeds the actor filter).
   - `GET /api/activity` — JSON preview: filters + `limit` (default 100, max 500), newest first,
     with `total` = matching row count.
   - `GET /api/activity/export.csv` — same filters, full matching set, ordered by `seq` ascending.
     The path is under `/activity/` rather than the draft's `/api/activity.csv` so the router
     keeps one prefix.
3. **Permission:** `require("reports", "view")`. Admin, Editor and Viewer all hold it; no new
   module is needed.
4. **Filters** (all optional, all combined with AND, all always scoped to `user.tenant_id`):
   `date_from` / `date_to` (YYYY-MM-DD, both inclusive, UTC; invalid date → 400),
   `actor_user_id`, `action` (exact), `entity_type` (exact), `entity_id` (exact).
5. **Cap:** the CSV is limited to **50,000 rows**. If the filter matches more, the export is
   refused with 400 and the message tells the user to narrow the date range. Refusing is chosen
   over silent truncation because a truncated audit export looks complete and is not.
   The count query runs first, so the response is never a partial file. Rows are then fetched
   in one bounded query (≤ 50,000), so memory is bounded by the cap.
6. **CSV columns:** `created_at, seq, actor_kind, actor_user_id, actor_name, actor_email,
   actor_label, action, entity_type, entity_id, detail, prev_hash, entry_hash`.
   `actor_name`/`actor_email` come from a LEFT JOIN on `users`. `prev_hash` is included so an
   auditor can re-verify the chain from the file alone.
   - UTF-8 with a BOM so Excel detects the encoding (still UTF-8).
   - Cells that start with `= + - @ TAB CR` are prefixed with `'` (CSV/formula injection).
     Names, labels and details are user-controlled text.
7. **Self-record:** a successful export writes `activity.exported` via `activity.log` with
   `detail = {date_from, date_to, actor_user_id, action, entity_type, entity_id, row_count}`.
   The export is computed before that write, so the file does not contain its own record.
8. **Tenant isolation:** every query filters `activity_log.tenant_id == user.tenant_id`. The
   LEFT JOIN to `users` is by primary key only, so it cannot widen the result set.
9. **UI:** a new "Activity log" section on `webui/src/pages/admin/Reports.tsx` (not on the public
   trust page): filter bar (from, to, actor select, action, entity type, entity id), a preview
   table (100 rows), and a "Download CSV" button. The button uses `downloadFile` from
   `lib/api.ts`, because a plain `<a href>` cannot send the bearer token. On a 400 (cap or bad
   input) the server's message is shown.

## Steps (small commits)

1. `api: activity log read + CSV export router` — `api/routers/activity.py`, `api/main.py`.
2. `tests: activity export (tenant isolation, filters, cap, self-record, CSV shape)` — pytest.
3. `webui: activity log section on Reports` — UI + Playwright spec.
4. `docs: test cases for #24` (local-only, `docs/` is gitignored) — the plan and manual test cases.

## Test plan

- pytest (`tests/test_activity_export.py`): tenant isolation (other tenant's rows absent from
  JSON, CSV and actor list); each filter; invalid date → 400; cap → 400 with count in message;
  CSV header order and BOM; formula-injection prefix; `activity.exported` row written with the
  filters; a Viewer-role caller can download (reports.view), a user with no role gets 403.
- Playwright: Reports page shows the section, filter by action narrows preview, download
  produces a `.csv` with the header row.
- Manual test cases in `docs/testcases/24-testcases.md`.

## Open items / limits

- The export runs in the request, not as a background job. The 50,000-row cap keeps that bounded.
- `activity.log` swallows its own write failures (existing convention). For the export record
  that means a failed self-record would still return the file. Noted; not changed here.
- `actor_kind` is still `system` for most rows because `activity.log` does not pass it. The
  export shows what is stored, as the issue asks.

## Summary (as built)

**What changed** (branch `24-audit-log-csv-export`, 4 commits, nothing pushed):
- `api/routers/activity.py` (new): `GET /api/activity/actors`, `GET /api/activity` (preview,
  `limit` ≤ 500), `GET /api/activity/export.csv` (cap 50,000 rows, refused above it).
  Gated by `reports.view`; every query is tenant-scoped. Each export writes `activity.exported`.
- `api/main.py`: registers the router. No schema change, no migration file.
- `webui/src/pages/admin/ActivityLog.tsx` (new), wired into `webui/src/pages/admin/Reports.tsx`:
  filters, a 100-row preview, and a Download CSV button that sends the bearer token.
- `tests/test_activity_export.py` (new): tenant isolation, filters, date validation, CSV shape,
  formula neutralisation, cap, self-record, Viewer allowed / role without `reports.view` refused.
- `webui/e2e/72-activity-log.spec.ts` (new): preview filter, CSV bytes, export recorded.
- `docs/plans/24-plan.md` and `docs/testcases/24-testcases.md`: written here, but `docs/` is in
  `.gitignore` (local only), so they are not in the commits.

**How to run:**
- API: `.venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 18241`
- UI: `cd webui && npm run dev -- --port 18240 --strictPort`
- Manual steps: `docs/testcases/24-testcases.md`.
- pytest: `.venv/bin/python -m pytest -q tests/test_activity_export.py` — **needs a scratch test
  database** (see status).
- Playwright: `bash e2e.sh 72-activity` — uses the project's own e2e stack.

**Test status (database `sr_auditrail_test_24`, ports UI 18240 / API 18241):**
- pytest, new file `tests/test_activity_export.py`: 9 passed.
- pytest, full suite: 576 passed, 1 skipped (the skip predates this change).
- Playwright `webui/e2e/72-activity-log.spec.ts`: 4 passed (setup + 3 tests), run via
  `E2E_DATABASE_URL` / `E2E_API_PORT` / `E2E_UI_PORT` overrides so the project's own e2e
  database was not touched.
- `npx tsc --noEmit` on webui: passes.
- Setup used for the browser run: `scripts/init_db.py --force --blank` on the test database
  (the full seed needs `data/extracted/all_controls.json`, which is absent here), a signup for
  the auth-setup login, and `scripts/set_dev_password.py audit_rail`.
- Environment note: Playwright's expected headless-shell path was missing, so
  `~/.cache/ms-playwright/chromium_headless_shell-1234/.../chrome-headless-shell` is a symlink to
  the system Chrome at `/opt/google/chrome/chrome`.
