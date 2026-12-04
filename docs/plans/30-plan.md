# Issue #30 — Outbound webhooks for task, document and evidence events

Source: `/workspace/SR/AUDITRAIL/issue-drafts/03-webhooks.md` (the `gh` CLI was not authenticated in
this session, so the draft was used as the issue body). Branch `30-outbound-webhooks`.
Note: no `staging` branch exists in this clone; work is on the current branch (`main` history).

## Decisions

| # | Decision | Why |
|---|----------|-----|
| D1 | Two tables: `webhook_endpoints` and `webhook_deliveries` (one row per event × endpoint, a queue with status), plus `webhook_delivery_attempts` (one row per HTTP try). | Issue asks to record every attempt with status/error/timestamp; a single row cannot hold N attempts cleanly. |
| D2 | Events are written **inside the caller's transaction** via a SAVEPOINT (`conn.begin_nested()`), inside try/except. | Atomic with the change (no event for a rolled-back change); a webhook write failure cannot break the caller (savepoint rolls back only itself). |
| D3 | HTTP delivery happens **outside** request transactions, in a worker (`flush_due_deliveries`) run by the existing APScheduler. Claims use `FOR UPDATE SKIP LOCKED` and a lease in `next_attempt_at`. | A slow customer URL can never stall a publish. |
| D4 | Retry: 3 attempts total. Attempt 1 is due immediately; retry delays 60 s, then 300 s (`WEBHOOK_RETRY_DELAYS`). A delivery that exhausts its attempts is `FAILED`. | Small, documented, testable with an injected clock. |
| D5 | Endpoint auto-disables after **5 consecutive failed deliveries** (`consecutive_failures` counter, reset on success). `disabled_reason` says why; the UI shows it. | "Disable after repeated failures" needs a threshold; 5 is documented. |
| D6 | Signature: `X-AuditRail-Signature: sha256=<hex HMAC-SHA256(secret, raw body)>`, plus `X-AuditRail-Event`, `X-AuditRail-Delivery` (delivery id, stable across retries), `X-AuditRail-Timestamp`. Body is canonical JSON bytes that we sign and send verbatim. | Receivers can verify the exact bytes. |
| D7 | Secret: generated with `secrets.token_urlsafe(32)`, returned **once** on create. **Stored in plaintext** in `webhook_endpoints.signing_secret`, because HMAC needs the raw key. Reads never return it. | A hash cannot sign. Encryption at rest was not possible: installing `cryptography` was refused in this session. **Flagged for the owner to decide** (encrypt with a key from env in a follow-up, or accept). |
| D8 | Permissions: `org` module (already admin-only, `ADMIN_MODULES`). List = `org.view`; create = `org.add`; patch/delete/test/deliveries = `org.edit`. | Avoids a new module; admin-only is the right audience. |
| D9 | `evidence.expired` is driven by a sweep in `run_maintenance` on `evidence.valid_until < today` (evidence has no persisted "expired" state). De-duplication table `webhook_expiry_marks (evidence_id, valid_until)` so each expiry date fires once; renewing `valid_until` creates a new mark and a new future event. Mark and event are written in one transaction. | Evidence freshness is computed, not stored; this keeps the event exactly-once per expiry date. |
| D10 | Test ping (`POST /api/webhooks/{id}/test`) is synchronous, bypasses the event filter, is recorded as a delivery with `event_type='webhook.test'`, and returns the HTTP status or error to the admin. It does **not** count toward auto-disable. | Immediate feedback for the admin. |
| D11 | `_REQUIRED_COLUMNS` gets a tables check entry for `webhook_endpoints` (and the other two new tables), so the API refuses to boot on an old DB. The `_check_schema_drift` mechanism checks `(table, column)`, so each new table is checked by its key column with the hint pointing at `db/migrations/30-outbound-webhooks.sql`. | Matches the existing `task_run_evidence` pattern. |
| D12 | Event payload: `{"id": <delivery id>, "type": ..., "created_at": ..., "tenant_id": ..., "data": {...}}` with small, ids-plus-names data per event. No document bodies, no evidence file contents. | Keep customer data out of third-party URLs. |

## Event hooks

| Event | Hook point |
|-------|-----------|
| `task.overdue` | `tasks_engine.mark_overdue`: per flipped run, `emit(conn, tenant, …)` |
| `task.completed` | `tasks.complete` route, inside its `engine.begin()` after `complete_run` (run completion; a one-off task that closes is included) |
| `document.submitted_for_approval` | `documents.submit_for_approval`, inside its transaction |
| `document.approved` | `documents.decide`, when the round becomes APPROVED |
| `document.published` | `documents.publish`, inside its transaction |
| `document.signed` | `signing.sign_submit`, inside its transaction (public route; tenant comes from the token row) |
| `evidence.uploaded` | `evidence.upload_evidence`, inside its transaction |
| `evidence.expired` | `tasks_engine.run_maintenance` sweep (D9) |

## Data model (`db/schema.sql` + `db/migrations/30-outbound-webhooks.sql`)

- `webhook_endpoints`: id, tenant_id, url, description, signing_secret, event_types text[], status
  (`ACTIVE`/`DISABLED`), disabled_reason, consecutive_failures int, created_at, updated_at, created_by_member_id.
- `webhook_deliveries`: id, tenant_id, endpoint_id, event_type, payload text (exact bytes sent),
  status (`PENDING`/`DELIVERED`/`FAILED`), attempts int, next_attempt_at, created_at, last_error, delivered_at.
- `webhook_delivery_attempts`: id, tenant_id, delivery_id, attempt, response_status int, error text, attempted_at.
- `webhook_expiry_marks`: tenant_id, evidence_id, valid_until, fired_at, PK (evidence_id, valid_until).

Composite FKs pin tenant_id (same pattern as `task_run_evidence`).

## API (`api/routers/webhooks.py`, mounted in `main.py`)

- `GET /api/webhooks` (org.view), `POST /api/webhooks` (org.add, 201, returns secret once)
- `PATCH /api/webhooks/{id}` (url/description/event_types/status; re-enabling resets the failure counter) and `DELETE` (org.edit)
- `POST /api/webhooks/{id}/test` (org.edit)
- `GET /api/webhooks/{id}/deliveries` (org.view, latest 50 with attempts)
- `GET /api/webhooks/event-types` (org.view), the allowed list.

## Tests

- Pure (no DB, run now): signature (HMAC over exact bytes, verify round trip, tamper fails), retry
  schedule and terminal state, event-type validation, auto-disable threshold.
- DB-backed (pytest, `tests/test_webhooks.py`): CRUD + secret not returned on reads, event filter
  (subscribed vs not), each hook emits, delivery failure does not fail the caller (task complete with a
  dead URL still returns 200), attempts recorded, auto-disable, evidence.expired dedupe.
- Playwright (`webui/e2e/72-webhooks.spec.ts`): admin creates endpoint, sees secret once, sends test ping.

## Caveats

- Secret storage (D7): plaintext in `webhook_endpoints.signing_secret`. Installing `cryptography` for
  encryption at rest was refused in this session. Needs an owner decision.
- The DB-backed tests were first blocked because the pytest guard refuses names without `test`/`e2e`.
  The DB is now `sr_auditrail_test_30`, which the guard accepts, so they run.
- The existing Playwright suite (`e2e.sh`, `audit_rail_e2e`) was not run; only the new standalone spec was.

## Steps (commits)

1. Schema + hand migration + `_REQUIRED_COLUMNS` entry.
2. `api/core/webhooks.py`: event catalogue, signing, emit, delivery worker, retry, auto-disable.
3. Router `api/routers/webhooks.py` + registration in `main.py` + scheduler job.
4. Hooks in tasks, tasks_engine, documents, signing, evidence (+ expiry sweep).
5. pytest tests.
6. Web UI: admin Webhooks section, Playwright spec.
7. Manual test cases in `docs/testcases/30-testcases.md`.

## Summary

**What changed**
- DB: four tables in `db/schema.sql`, hand migration `db/migrations/30-outbound-webhooks.sql`, startup drift check in `api/main.py`. Applied to `sr_auditrail_test_30`.
- API: `api/core/webhooks.py` (sign, emit, worker, retry, auto-disable, expiry sweep), `api/routers/webhooks.py` (admin-only CRUD, test ping, deliveries), hooks in tasks, tasks engine, documents (submit/approve/publish), signing (document.signed), evidence (upload and expiry sweep). Delivery worker on the scheduler (`webhook_flush_seconds`, 30 s).
- UI: `webui/src/pages/admin/Webhooks.tsx`, mounted on the Admin page.

**How to run**
- API: `.venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 18301`; UI: `webui/` with `VITE_PORT=18300 VITE_API_TARGET=http://127.0.0.1:18301 npm run dev -- --host 127.0.0.1`.
- pytest: `DATABASE_URL=<value from api/.env> .venv/bin/python -m pytest -q`.
- Browser: from `webui/`, `E2E_DATABASE_URL=<api/.env value> E2E_API_PORT=18301 E2E_UI_PORT=18300 npx playwright test --project=standalone`.
- Manual cases: `docs/testcases/30-testcases.md`.

**Test status**
- Full pytest suite: **595 passed, 1 skipped** (includes 28 new webhook tests).
- Playwright standalone spec `72-webhooks.standalone.spec.ts`: **passes**.
- Existing Playwright suite (`e2e.sh`): not run (needs the seeded `audit_rail_e2e`).
- Manual test cases: written, not executed by a browser agent.
- `tsc --noEmit`: clean.

**Decisions to review**
- Retries: 3 tries, 60 s then 300 s. Auto-disable after 5 failed deliveries in a row.
- Secret stored in plaintext (D7). Redirects count as failures.
- `evidence.expired` comes from a maintenance sweep with dedupe marks.
