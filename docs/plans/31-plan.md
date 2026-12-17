# #31 — Training and security awareness

Branch `31-training-awareness` (from `origin/staging` 4ca5360). PR base: `staging`.
Sources: issue #31 + the project owner's decision comment (17 Dec 2026), `docs/ref-1.3.0/PLAN.md` §#31 and
"Email", mockups 05 (catalogue) and 06 (assignments + Mark complete).

## Binding decisions (from the issue)

1. **Completion**: the assignee (if they have a login), their manager, or a training editor marks
   an assignment complete, with optional evidence (file or note). Enforced in the API, hidden in
   the UI.
2. **No quiz** in 1.3.0.
3. **Content** is a URL, an uploaded PDF, or both.
4. **Menu**: Training sits under **Organisation**, next to People.
5. **Email**: off in production (mail is off whenever `SMTP_HOST` is empty). Build training
   assigned / due soon / overdue templates behind that switch, with tests for both states.

## What exists

`trainings` and `training_assignments` (schema.sql M12), RLS enabled on both (generic loop),
`v_work_queue` already emits `training_due` rows, `evidence` cross-layer FK on assignments,
outbox + templates from #26, webhooks from #30, scoped API tokens from #27 (scopes come from
`MODULES`, so a new module is automatically a token scope). No API, no UI.

## Data model — `db/migrations/31-training.sql` + `db/schema.sql`

New columns only (no new tables):

| table | column | notes |
|---|---|---|
| trainings | `content_url text` | CHECK `^https?://` |
| trainings | `content_file_id text` | FK `(content_file_id, tenant_id) → files` ON DELETE SET NULL |
| training_assignments | `completion_note text` | the "note" half of optional evidence |
| training_assignments | `completed_by_user_id text → users` | who marked it complete (audit) |
| training_assignments | `waive_note text` | required by the API when waiving |
| training_assignments | `assigned_by_user_id text → users` | who assigned |

Plus index `ix_ta_person (tenant_id, person_id)`. Migration: owner-only guard (same as 28),
`ADD COLUMN IF NOT EXISTS`, guarded constraints, idempotent RLS enable + `tenant_isolation`
policy on both tables (ENABLE, never FORCE — consistent with every other table and required by
the SECURITY DEFINER lookups), `GRANT … TO app_rw`, RBAC backfill of the `training` module on
every organisation's system roles (Admin all four, Editor view/add/edit, Viewer view; custom
roles untouched). All columns listed in `_REQUIRED_COLUMNS` with the migration as the hint.

**Views**: none changed. `v_work_queue` keeps its definition; it is read with an explicit
`tenant_id = :caller` filter, so it is correct both before and after #55 makes it
`security_invoker`. → **merge after #55** (recommended order), no rebase needed.
`v_people_effective_state` is unaffected (no `people` column added).

## RBAC

New module `training` = CRUD in `api/core/permissions.py` ("Training"). Admin: all. Editor:
view/add/edit (by the existing rule). Viewer: view. System roles re-sync on signup; the migration
backfills existing tenants.

Completion rule (`_can_complete`):
- holder of `training.edit` → any assignment in the tenant;
- caller's linked person (`people.user_id`) **is** the assignee;
- caller's linked person is the assignee's **direct manager** (`people.manager_id`);
- anyone else → **403**. Machine tokens: only with `training.edit`.
Picking an *existing* evidence item additionally needs `evidence.view` (otherwise linking an
arbitrary evidence id would let the assignee download it through the assignment = cross-module
read). Uploading a file is allowed to anyone who may complete.

"My training" (own + direct reports' assignments) needs no module permission — just a member
with a linked person.

## API — new `api/routers/training.py`

- `GET /api/trainings` (view) — catalogue with per-training counts (total, completed, open,
  overdue) and content flags. `GET /api/training/summary` (view) — KPI cards.
- `POST /api/trainings` (add), `GET /api/trainings/{id}` (view), `PATCH /api/trainings/{id}`
  (edit), `POST /api/trainings/{id}/retire` and `/reactivate` (edit), `DELETE` (delete; 409 if it
  has any assignment — retire instead).
- `POST /api/trainings/{id}/content` (edit) multipart PDF (sniffed `%PDF-`, size limit);
  `DELETE …/content` (edit); `GET …/content` — view, or an assignee/manager of one of its
  assignments.
- `POST /api/trainings/{id}/assign` (edit) — exactly one of `person_ids` / `department` /
  `all_active`, plus `due_at`. Only ACTIVE trainings, only effectively-ACTIVE people; skips
  anyone with an open (ASSIGNED/OVERDUE) assignment; returns `{created, skipped[]}`. Queues the
  "assigned" mail per person (no-op when mail is off).
- `GET /api/training-assignments?training_id=&status=&department=&person_id=` (view) —
  overdue first, then due date.
- `POST /api/training-assignments/{id}/complete` — multipart: `completed_on` (date, default
  today, not in the future), optional `note`, `evidence_id`, `file`. A file becomes an `evidence`
  row (type "Certificate", FILE medium) linked via `evidence_id`, so completion is kept as
  evidence in the vault. COMPLETED/WAIVED → 409. Recurring trainings open the next assignment at
  **previous due date + cadence** (completion date if there was no due date); skipped if the
  training is retired or the person inactive; unique key makes it idempotent.
- `POST /api/training-assignments/{id}/waive` (edit) — `note` required.
- `GET /api/training-assignments/{id}/evidence` — the linked evidence file; same visibility as
  completing (view, own, manager).
- `GET /api/training/me` — `{person, mine[], team[]}` for the caller's linked person.
- `GET /api/people/{id}/trainings` (training.view) — a person's history.
- `GET /api/training/report.pdf` and `report.csv` (view, optional `training_id`) — completion
  report per training (letterheaded PDF via `render_pdf`; CSV with formula-injection guard).
- Dashboard: new `training_due` queue read from `v_work_queue` (tenant-filtered, overdue or due
  within 14 days), returned only to callers with `training.view`.

Activity log on every mutation. Webhooks: `training.completed`, `training.overdue` added to
`EVENT_TYPES`.

## Scheduler + email (`api/domain/training.py`, hooked into `run_maintenance`)

- `mark_overdue`: ASSIGNED past due on ACTIVE trainings → OVERDUE; in-app notification to the
  assignee (if login) and the owner (if login, distinct); overdue mail; `training.overdue` webhook.
- `queue_due_soon`: open assignments due within 3 days → due-soon mail (dedupe key per
  assignment + recipient, so one mail per assignment).
- Templates `training_assigned`, `training_due_soon`, `training_overdue` in
  `email_templates.py`, linking to `/training?tab=mine`. Recipient: the person's login email,
  else `people.email`. `email_outbox.enqueue` writes nothing when `SMTP_HOST` is empty.

## UI (mockups 05/06)

- Shell: **Training** under Organisation after People ("New" badge). Visible with
  `training.view`, or when `/api/training/me` reports a linked person (so an assignee with a
  custom role still finds My training).
- `/training` page: KPI cards, tabs **Catalogue / Assignments / My training**
  (`?tab=`). Catalogue table (Training, Repeats, Content, Completed bar x/y, Overdue, Status);
  row → drawer (details, open link / PDF, edit, upload/remove PDF, assign, retire/reactivate,
  delete). "New training" modal and "Completion report" button. Assign modal (people picker,
  department, all active, due date).
- Assignments tab: filters (training, status, department), table Person/Training/Due/
  Completed/Status/action; **Mark complete** dialog as in mockup 06 (completed on, evidence:
  choose from evidence — only with `evidence.view` — or upload, note, recurrence hint,
  **Waive…** only for editors).
- My training: own assignments (open content, Mark complete) + "My team" for managers.
- People drawer: Training section (with `training.view`). Dashboard: "Training due" queue.
- Buttons are hidden by permission; the API is the boundary.

## Test plan

**pytest `tests/test_training.py`**: create/patch/retire/delete rules; URL validation; PDF
upload sniffing + download visibility; assign by people / department / all-active, skip open +
inactive, retired refused, exactly-one-mode; complete by assignee / manager / editor, 403 for
another member and for a Viewer on someone else's; future date refused; evidence file creates an
evidence row; evidence_id needs `evidence.view` and same tenant; double complete 409; waive needs
edit + note; recurrence from due date (early completion doesn't drift), idempotent, skipped when
retired; overdue flip + notifications (assignee + owner), retired trainings not flipped; mail
off → nothing queued for assign/due-soon/overdue; mail on (monkeypatched SMTP host, no send) →
right templates/recipients, deduped; webhooks; system roles + API-token scopes; Viewer read-only;
no-permission custom role 403 on catalogue but sees My training; tenant isolation through the
API and RLS as app_rw; `v_work_queue` training rows tenant-scoped and on the dashboard;
migration idempotent, backfills system roles only, refuses app_rw, creates columns on a DB
without them; boot guard names the migration; report PDF/CSV.

**Playwright `webui/e2e/74-training.standalone.spec.ts`** (own org, spare ports): one test per
UI test case in `docs/testcases/31.md`, run as Super Admin, Admin, Editor, Viewer and a
no-permission custom role (plus an assignee login and a manager login).

**Manual cases** `docs/testcases/31.md`; results table per TC and role at the bottom.

**Suites**: full pytest, `npx tsc --noEmit`, full Playwright (standalone project on spare ports
18662/18663 against my DB; the seeded `chromium` project as far as this box allows — E2E hooks
stay off), then browser testing on my dev stack (UI 18660 / API 18661).

## Out of scope / later

Quizzes, generated `training_records` document, an employee portal, LMS integrations, rolling a
waived assignment forward (a waiver closes this cycle only; reassign via "all active").

## Final summary

- **PR:** https://github.com/CodeColla/audit_rail/pull/60 (`31-training-awareness` → `staging`, "Closes #31"). Not merged.
- **Tests:**
  - full pytest 743 passed, 1 skipped (baseline 704 + 39 new)
  - pytest on a scratch merge with `origin/55-view-security-invoker`: 775 passed, 1 skipped
  - `npx tsc --noEmit` clean
  - Playwright standalone project 50/50, of which 22 are `74-training.standalone.spec.ts`, green twice on spare ports 18662/18663 and once on the dev stack 18660/18661
  - browser per role, all PASS: Super Admin, Admin, Editor, Viewer, role without the module, manager, assignee
  - upgrade from a 1.2.0 schema checked by hand (TC-31-23/24)
  - details in `docs/testcases/31.md`
- **Not run:** the seeded Playwright `chromium` project (284 tests). `scripts/seed_e2e.py` needs `data/extracted/all_controls.json`, which is gitignored and absent on this box. This is pre-existing.
- **Development link:** issue #31 lists the linked branch `31-training-awareness`. `closedByPullRequestsReferences` is empty because "Closes #31" only links a PR whose base is the default branch (`main`); this PR targets `staging`. The issue will close when staging reaches main with that text, or by hand.
- **Merge order:** merge after #55 (PR #57). No rebase was needed: v_work_queue and `_INVOKER_VIEWS` are untouched, and the merge is clean and green. The `.gitignore` `/vault/` line is the same as in #57. Small additive conflicts are possible with #58/#59 in `permissions.py`, `main.py`, `App.tsx` and `Shell.tsx`.
- **Deploy:** run `db/migrations/31-training.sql` as the owner before the new API image. Prod separately, by hand. Email stays off in prod.
- **For the owner:**
  1. Should a waiver of a repeating training roll forward to the next cycle?
  2. Should certificate uploads stay visible in the general Evidence list?
  3. OK to keep `E2E_REUSE_STACK` in the Playwright config?
