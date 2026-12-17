# Plan — #32 Access review campaigns, CSV first (1.3.0)

Branch `32-access-review-campaigns`, based on `origin/staging` 4ca5360 (1.2.0). PR into `staging`.
Brief: `watchdog-1.3.0/briefs/32.md`. Issue: CodeColla/audit_rail#32 (body + the project owner's decision
comment of 17 Dec 2026). Release plan: `docs/ref-1.3.0/PLAN.md` § "#32", decisions § 3,
release notes § 4. Mockups 07 (campaign list) and 08 (workspace + Decide dialog).

## Binding decisions (the project owner, 17 Dec 2026)

| # | Decision | Where it lands |
|---|---|---|
| S1 | Anyone with `access_reviews.edit` decides any entry. No per-source / per-entry reviewer. | `decide` route needs `access_reviews.edit` only; no reviewer columns. |
| S2 | Revoke is recorded as a decision, later marked **actioned** with a note. No follow-up task. | New entry columns `revocation_actioned_at/_by_person_id/_note`; `POST …/revoke-actioned`. No tasks code touched. |
| S3 | Access-review pack downloads as **PDF and DOCX**. | `GET …/pack.pdf`, `GET …/pack.docx`, reusing `render_pdf` / `render_docx` + letterhead. |
| S4 | Menu: **Access reviews under Organisation, next to People**. | `Shell.tsx` NAV, `New` badge. |
| S5 | Email stays off in prod. Review-started + reviewer-reminder templates behind the existing switch, with tests (local sink only). | `email_templates.py`, `email_outbox.enqueue` (no-op when `SMTP_HOST` empty), scheduler hook. |

## My decisions (explained in the PR)

| # | Decision | Why |
|---|---|---|
| D1 | Migration `db/migrations/32-access-reviews.sql` adds: `access_review_campaigns.due_at`, `.owner_person_id` (FK people, SET NULL); `access_review_entries.account_name`, `.revocation_actioned_at`, `.revocation_actioned_by_person_id` (FK people, RESTRICT), `.revocation_note`, CHECK `are_actioned_needs_revoke`; `access_review_decisions.seq` (bigserial insertion order: `decided_at` is second-resolution, so history needs a tiebreak, as `incident_events` has). Re-asserts RLS (ENABLE + `tenant_isolation`, **never FORCE** — same as 25/28: the SECURITY DEFINER lookups rely on the owner not being forced; "consistent with the others" = ENABLE) and grants `app_rw` on the 5 tables. Backfills the `access_reviews` module into system roles. Owner-only guard. Idempotent. | PLAN.md recommends real columns over stuffing due date/owner into the description. Decision S2 needs the actioned columns. |
| D2 | RBAC module `access_reviews` = CRUD. Admin all; Editor view/add/edit; Viewer view. **add** = create a campaign; **edit** = edit details, import/remove sources, start, decide, mark actioned, complete, cancel, store pack as document; **delete** = delete a DRAFT campaign; **view** = list, workspace, history, template, pack downloads. Custom roles are not backfilled (ticked on the Roles screen; the matrix comes from `MODULES`). | Mirrors #28 D3. |
| D3 | Decisions need a `people` row (`decided_by_person_id` FK). The caller's linked person is used; if the login has none, it is linked by email to an unlinked person, else a person is created (same rule as migration 43 / signup). A machine token without a linked login gets 403. | Every member must be able to decide (S1) even if they were added before #43. |
| D4 | CSV import is **all-or-nothing per file**: preview lists every bad row (row number + reason); commit refuses a file with any bad row (400, same list). | A source is the evidence of "who had access"; silently importing part of it would make the review incomplete. Bad rows are reported, never dropped. |
| D5 | Accepted columns: `email`, `account_name`, `roles` (`;` or `|` separated), `is_admin` (true/false/yes/no/y/n/1/0), `mfa_status` (enabled/disabled/unknown, also on/off), `account_type` (user/service_account/service), `last_login` (ISO date or date-time, or an Excel date). Each row needs `email` or `account_name`. Duplicate account in one file = bad row. `.csv` or `.xlsx`, ≤ 2 MB, ≤ 5,000 rows. Template at `GET /api/access-reviews/import/template.csv` (placeholder example.com rows). | PLAN.md column list; `xlsx_io.read_rows` already reads both formats. |
| D6 | Flags (documented in the router + UI legend): `ORPHANED` (no person matched by email — service accounts too, they need an owner), `NO_MFA` (MFA disabled, not admin), `ADMIN_NO_MFA` (admin with MFA disabled), `DORMANT_90D` (last login > 90 days before import; blank = no flag), `INACTIVE_PERSON` (matched person INACTIVE or contract ended). | Issue + PLAN.md list; one flag per problem so counts are not doubled. |
| D7 | Status machine: DRAFT → (start, needs ≥ 1 entry) IN_PROGRESS → (complete) PENDING_ACTIONS if any un-actioned REVOKE, else COMPLETED. PENDING_ACTIONS → COMPLETED automatically when the last revoke is actioned. DRAFT / IN_PROGRESS → CANCELLED. Complete is blocked while any entry is PENDING **or ESCALATE** (escalated is not a final answer); DEFER is allowed. Sources can be imported in DRAFT and IN_PROGRESS, removed only in DRAFT. Decisions only in IN_PROGRESS. Revoke can be marked actioned in IN_PROGRESS or PENDING_ACTIONS; once actioned the entry's decision is frozen. COMPLETED / CANCELLED are read-only. | Issue scope + acceptance criteria. |
| D8 | "Modify" (brief) = changing a decision: always a new `access_review_decisions` row; the entry columns mirror the latest row. History is visible in the Decide dialog. The DB trigger refuses UPDATE on history. Note required for REVOKE / DEFER / ESCALATE, optional for APPROVED. | Append-only rule; a revoke without a reason is weak evidence. |
| D9 | Evidence document: `POST …/export-document` (needs `access_reviews.edit` + `documents.add`, campaign PENDING_ACTIONS or COMPLETED) creates a GENERATED `REPORT` document (`generator_key='access_review'`, CONFIDENTIAL) with a published version holding the pack HTML and its stored PDF, and sets `campaigns.document_id`. Exporting again publishes the next minor version and supersedes the old one. | Issue "optionally generate a document"; PLAN.md "store it as a document". |
| D10 | Webhook event `access_review.completed` (campaign closed: data campaign id, name, status) — the only new event. Activity log: `access_review.created/updated/started/source_imported/source_removed/decided/revoke_actioned/completed/cancelled/deleted/document_exported`. | Issue asks for activity on start, import, each decision, completion; webhooks follow the #30 pattern. |
| D11 | Email: on start, each member holding `access_reviews.edit` gets "Access review started" (dedupe `access_review_started:{campaign}:{user}`). Scheduler: IN_PROGRESS campaigns with a due date within 3 days (or overdue) and pending entries send "Access review reminder" once per reviewer per due date (dedupe includes the due date, so moving it re-arms). No queue rows when mail is off. | S5. |
| D12 | The mockup's "Revocation owner and due date" fields are left out. | S2: no follow-up task; the actioned note records who removed it. |

## API (`api/routers/access_reviews.py`, mounted after `people`)

- `GET /api/access-reviews` (view) — campaigns + per-campaign counts + summary tiles.
- `POST /api/access-reviews` (add) — DRAFT. `GET/PATCH/DELETE /api/access-reviews/{id}`.
- `POST /{id}/start|complete|cancel` (edit).
- `GET /import/template.csv` (view). `POST /{id}/sources/preview` (edit, multipart). `POST /{id}/sources` (edit, multipart, `name`). `DELETE /{id}/sources/{sid}` (edit, DRAFT). `GET /{id}/sources/{sid}/file` (view).
- `GET /{id}/entries?status=&flagged=&unmatched=&to_action=&source_id=&q=` (view) — unmatched, then flag_count desc.
- `POST /{id}/entries/{eid}/decide` (edit). `GET /{id}/entries/{eid}/history` (view). `POST /{id}/entries/{eid}/revoke-actioned` (edit).
- `GET /{id}/pack.pdf`, `GET /{id}/pack.docx` (view). `POST /{id}/export-document` (edit + documents.add).
- Every query filters on `tenant_id` (RLS is the backstop). Business errors → chosen HTTPException; unexpected → loguru + generic 500.
- `main.py`: `_REQUIRED_COLUMNS` gets the new columns with the migration hint.

## UI

- `pages/accessreviews/AccessReviews.tsx` — mockup 07: eyebrow Organisation, 4 tiles (open campaigns, entries awaiting decision, revoke decisions to action, completed this year), table Campaign/Sources/Due/Decided bar/Status, **New campaign** modal (name, description, due date, owner).
- `pages/accessreviews/Campaign.tsx` — mockup 08: header + status + actions (Import CSV, Start, Complete, Cancel, PDF, DOCX, Store as document, Edit), source cards, progress card with per-decision counts, filter chips (Pending / Flagged / Unmatched / Revoke to action / All) + source filter + search, entries table, **Decide** dialog (4 radio cards, note, history, append-only hint), **Mark actioned** dialog, **Import CSV** dialog with preview and template link. Viewer: read-only banner, downloads only.
- Shell nav under Organisation after People, `New` badge; routes wrapped in `RequireCan module="access_reviews"`.

## Tests

- pytest `tests/test_access_reviews.py`: create/patch/validation; template; preview (good, malformed headers, empty, bad rows with row numbers, duplicates, xlsx); commit refuses bad files; vault file + sha; email match (case-insensitive) and unmatched kept; each flag; start needs entries; decide writes history and syncs columns; change = new row; history UPDATE refused by trigger; note rules; complete blocked by PENDING / ESCALATE, allowed with DEFER; PENDING_ACTIONS → actioned → COMPLETED; actioned freezes decision; cancel; read-only after close; delete rules; pack PDF + DOCX; export-document versions; RBAC matrix (Admin / Editor / Viewer / no module → 403); API token scopes; person auto-link; tenant isolation (API 404s + RLS as app_rw); webhook; activity log; email templates queued only when mail is on, dedupe, reminder window, dispatch to a fake adapter; migration idempotent / backfill / refuses app_rw / creates columns; boot guard hint.
- Playwright standalone `webui/e2e/75-access-reviews.standalone.spec.ts`: one test per case in `docs/testcases/32.md` (plus TC-19, a role matrix), as Super Admin, Admin, Editor, Viewer and a no-permission role. Numbered 75 because PR #57 (#55) already uses 74.
- Manual cases `docs/testcases/32.md`, executed with Playwright against the dev stack UI 18680 / API 18681, results per TC and role at the bottom.

## Run order

1. Apply migration 32 to `sr_auditrail_test_v130_32` as the owner; start dev stack (18680/18681).
2. Full pytest (rebuilds my DB from schema.sql), then re-init the DB blank + apply 25/32 so the dev stack runs again.
3. `npx tsc --noEmit`; Playwright standalone on spare ports 18682/18683; full Playwright suite (seeded `chromium` project needs `audit_rail_e2e`, which is not mine — report if not run).
4. Browser pass on the dev stack, per role. 5. Commit, push, PR into `staging`, Development link check.

## Final summary

- **PR**: https://github.com/CodeColla/audit_rail/pull/61 (into `staging`, mergeable, not merged). Three feature
  commits plus this note, on top of `4ca5360`.
- **Tests**: new pytest file 45 passed. Final full pytest run: 748 passed, 1 skipped, 1 failed. The failure is a
  pre-existing flake, `test_registers_s7.py::test_timeline_holds_its_order_within_a_single_second`, whose premise
  that two inserts share a second broke under load; it passed 5/5 alone and in the earlier full run.
  `npx tsc --noEmit` clean. Playwright `standalone` project 45/45 on the spare stack (18682/18683), new spec 17/17
  there and on the dev stack (18680/18681). Seeded `chromium` project not run: it needs the shared `audit_rail_e2e`
  DB, which this sprint may not use.
- **Per role**: Super Admin, Admin, Editor, Viewer and a no-permission role all PASS; details in
  `docs/testcases/32.md` → Results. TC-17 (psql migration on a 1.2.0-shaped DB) and TC-18 (local mail sink) PASS.
- **Development link**: the branch `32-access-review-campaigns` is a linked branch of issue #32 (GraphQL
  `linkedBranches`). `closedByPullRequestsReferences` is **empty**: "Closes #32" is only honoured for PRs into the
  default branch (`main`), so merging #61 into `staging` will not close #32 automatically. It will close when
  staging is merged to main with the keyword, or by hand.
- **Merge order**: #57, #58, #59, #60 and this PR all add to the same lists (schema, main.py router list and
  `_REQUIRED_COLUMNS`, MODULES, webhook catalogue + its pinned test, email templates, tasks_engine, App.tsx,
  Shell.tsx, .gitignore). Resolve each conflict by keeping both sides. #57 adds the identical `/vault/` line. Keep
  this PR's de-duplicated boot-hint join. Run each migration (as owner, after 25) in merge order.
- **Left for the project owner**: the five open questions in the PR (escalate blocks completion; custom roles not
  backfilled; mockup's revoke owner/due fields omitted; all-or-nothing import; reviewer person auto-created).
  Running `32-access-reviews.sql` on dev, `audit_rail_e2e` and prod is a manual step.
