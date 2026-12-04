# #26 — Email delivery for task reminders and approval requests

Source: issue #26 (draft `05-email-reminders.md` in `/workspace/SR/AUDITRAIL/issue-drafts/`).
Branch: `26-email-reminders-and-approvals`.

## Base and environment notes

- The brief says "based on staging". There is no `staging` branch locally or on `origin`. The
  branch is cut from `main` (`f341750`), which is the latest mainline state. Rebase later if a
  staging branch appears.
- `gh issue view 26` cannot run here (gh is not authenticated). The issue body was read from the
  local draft file instead.
- `.env` / `api/.env` give `API_PORT=182261` and `VITE_PORT=182260`. Those are not valid TCP
  ports (max 65535), so the API and UI cannot be started on them. Automated tests and the schema
  work do not need the ports. Browser verification is blocked until the ports are corrected.
- The local DB is now `sr_auditrail_test_26`, on API port 18261 and UI port 18260 (the earlier
  6-digit ports were invalid). Only that DB is used. The conftest name guard accepts it.
- An earlier attempt to inspect the server's database list was denied by the auto-mode
  classifier and was not retried. The rollback smoke tests and the first `email_deliveries`
  migration run were against the earlier DB name, before the rename.

## Decisions

1. **Outbox table, not direct send.** `email_deliveries` (tenant, recipient, subject, body,
   template, entity, `dedupe_key`, status, attempts, error, created/sent timestamps).
   - Enqueueing happens inside the caller's transaction, so an approval or overdue flip and its
     email row commit or roll back together.
   - Sending happens after commit, so SMTP latency never holds a DB transaction open, and a mail
     failure cannot roll back the task or approval.
   - Status flow: `pending` → `sending` (claimed with `FOR UPDATE SKIP LOCKED`) → `sent` or `failed`.
     A `failed` row is not retried automatically. It records the error so the failure is visible.
     Automatic retry is deferred.
   - Dedupe: unique `(tenant_id, dedupe_key)`. Keys are `task_overdue:<run_id>:<email>`,
     `task_due_soon:<run_id>:<email>`, `approval:<decision_id>`. A second enqueue for the same key
     is a no-op, so each reminder or approval email goes out once.
2. **Disabled mail writes nothing.** When `SMTP_HOST` is unset, enqueue returns without writing a
   row and logs once that mail is disabled. The in-app `notifications` row is still written. A
   later-configured deployment does not replay old reminders.
3. **Mailer** (`api/core/mailer.py`): `send(message) -> None`, raising on failure. The dispatcher
   catches and records the error. Adapters: `SmtpAdapter` (smtplib, STARTTLS when configured) and
   an in-memory `RecordingAdapter` for tests, swapped in with `set_adapter()`.
4. **Config** (`api/core/config.py`, env): `SMTP_HOST` (empty = disabled), `SMTP_PORT` (587),
   `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_STARTTLS` (true), `SMTP_TIMEOUT_SECONDS` (10),
   `MAIL_FROM` (`hello@srassociates.co`), `PUBLIC_BASE_URL` (base for links in mail; default
   `http://localhost:3002`). Secrets stay in the env file, never in the repo.
5. **Reminder window.** Due-soon reminders fire for pending runs due within 3 days (today through
   today+3), on active tasks only. Overdue reminders fire when `mark_overdue` flips a run.
   The overdue flip happens once per run, and the dedupe key backs that up.
6. **Recipients.** Tasks: `assignee_member_id` → `tenant_members.user_id` → `users.email`, else
   `assignee_person_id` → `people.email`. Approvals: `document_approval_decisions.approver_person_id`
   → `people.email`. No email means no row; the in-app notification still stands.
7. **Dispatch points.** `run_maintenance()` dispatches after its transaction commits. The manual
   `POST /api/tasks/generate` dispatches after commit. `submit_for_approval` dispatches via a
   FastAPI `BackgroundTasks` after the response is built. Tests call the dispatcher directly.
8. **Schema.** `email_deliveries` added to `db/schema.sql`, with the same SQL in
   `db/migrations/26-email-deliveries.sql` (idempotent, `IF NOT EXISTS`). The table is also added to
   `_REQUIRED_COLUMNS` in `api/main.py` so the API refuses to start against a database missing it.
   The local DB `sr_auditrail_26` gets the migration applied by hand.
9. **Out of scope (as the issue says):** notification preferences, digests, password-reset or
   signup mail, PDF attachments, Slack, and NDA / vendor mail. The Admin "email configured" status
   and test-send button are optional and deferred; they are not part of this change. The UI does not change.

## Work breakdown (commits)

1. `Schema: email_deliveries outbox table` — schema.sql, migration file, drift check, config vars.
2. `Mailer: SMTP adapter, templates and outbox dispatch` — mailer.py, email templates, enqueue and
   dispatch helpers, unit tests that need no DB.
3. `Tasks: overdue and due-soon reminder emails` — tasks_engine hooks, run_maintenance and tasks
   router dispatch, DB tests.
4. `Documents: approval request emails` — submit_for_approval enqueue and background dispatch, DB tests.
5. `Docs: manual UI test cases` — local docs only (docs/ is gitignored), so the file is not committed.

## Acceptance (from the issue) and where it is covered

- Overdue task emails the assignee and still writes the in-app notification → tasks_engine + DB test.
- Due-soon task emails once, not on every tick → dedupe + DB test (two maintenance passes).
- Submit for approval emails each pending approver once with a working link → documents + DB test.
- Mail not configured: actions succeed, in-app notification written → unit + DB test.
- Mail provider error does not fail the action → dispatch test with a raising adapter.
- pytest needs no real mail server → RecordingAdapter.

## Summary

**What changed (branch `26-email-reminders-and-approvals`, four commits on top of `main`):**

- `db/schema.sql` + `db/migrations/26-email-deliveries.sql`: `email_deliveries` outbox, unique on
  `(tenant_id, dedupe_key)`. Drift check added in `api/main.py`. Config: `SMTP_*`, `MAIL_FROM`,
  `PUBLIC_BASE_URL`, all in `api/core/config.py`. SMTP is disabled when `SMTP_HOST` is empty.
- `api/core/mailer.py`: SMTP adapter (STARTTLS, optional login) and `RecordingAdapter` for tests.
- `api/domain/email_outbox.py`: `enqueue` (inside the caller's transaction, `RETURNING`-based dedupe)
  and `dispatch_pending` (claims with `SKIP LOCKED`, records failures on the row, never raises).
- `api/domain/email_templates.py`: task due-soon, task overdue, approval request.
- `api/domain/tasks_engine.py`: overdue mail from `mark_overdue`, `queue_due_soon` (3-day window),
  dispatch after `run_maintenance` commits. `api/routers/tasks.py`: `/tasks/generate` queues and dispatches too.
- `api/routers/documents.py`: `submit_for_approval` queues one mail per approver, dispatched via `BackgroundTasks`.
- Tests: `tests/test_email_mailer.py` (6), `tests/test_email_reminders.py` (9).
- Manual cases: `docs/testcases/26-testcases.md`.

**How to run:** pytest with `set -a; . ./api/.env; set +a; .venv/bin/python -m pytest -q`.
Mail on: set `SMTP_HOST` (plus port, STARTTLS, `MAIL_FROM`, `PUBLIC_BASE_URL`) in `api/.env`.
Reminders are produced by the scheduler (`SCHEDULER_ENABLED=true`), which runs once at startup.

**Test status:**
- Full pytest suite against `sr_auditrail_test_26`: **582 passed, 1 skipped**. This includes the 15 new tests.
- A live API boot on port 18261 passed the drift check and logged the disabled-mail message with no errors.
- Playwright: not written. The change adds no UI, so the approval and reminder flow is covered by the manual cases.
- Manual UI cases (`docs/testcases/26-testcases.md`): written, **not run** in a browser.

**Choices and limits:**
- No automatic retry of `failed` rows. A crash mid-send can leave a row in `sending`; there is no sweeper.
- Due-soon mail only (no in-app row for it). Overdue keeps the in-app notification.
- Admin "email configured" status and test-send button: not built (optional in the issue).
- The `docs/` directory is gitignored. The plan and test cases are force-added as requested.
