# Plan — #28 Questionnaire answer library (1.2.0)

Branch `28-questionnaire-answer-library`, based on `origin/staging` 33f2832 (1.1.0). PR into
`staging`. Brief: `watchdog-1.2.0/briefs/28.md`. Issue: CodeColla/audit_rail#28 (body + Sumit's
two decision comments of 6 Dec 2026).

## Starting point and how the old work is carried over

Pre-1.1.0 work sits in local branch `old-1.1-local-28` (5 commits on f341750). A rebase stops on
the first commit (`api/main.py`: old boot guard vs. 1.1.0 preflight/RLS posture check), and every
file needs 1.1.0 changes anyway (RBAC module instead of `audits`, RLS, `owner_engine` in tests,
standalone Playwright). **Decision: re-port by hand** into fresh commits on top of staging, using
the old code as the starting text. History stays clean and each commit builds on 1.1.0 as-is. The
old branch is not pushed.

## Binding decisions (Sumit, issue comments + brief)

| # | Decision | Where it lands |
|---|---|---|
| S1 | New RBAC module `answer_library` with `view` and `edit`. Super Admin, Admin, Editor: view+edit. Viewer: view. Backfilled into existing tenants. | `api/core/permissions.py` `MODULES`; migration 28 backfill |
| S2 | UI hides library screens/nav and edit actions by permission; API enforces the same (403). | `RequireCan` route, Shell nav, `can()` in pages; `require()` on every route |
| S3 | Anyone with edit can approve, including their own entry. | approve = `answer_library.edit`, no author check |
| S4 | Any edit to an Approved entry sends it back to Draft. | PATCH resets status, clears approver |
| S5 | Apply overwrites the current answer, no confirmation prompt. | Apply button calls the API directly |

## My decisions (explained in the PR)

| # | Decision | Why |
|---|---|---|
| D1 | Migration file `db/migrations/28-answer-library.sql`. | Repo convention names migrations after the issue number (20, 25, 26, 27, 30, 43 are issue numbers, not a sequence). Ordering is not implied by the number: the release checklist lists the run order explicitly. 28 runs **after** 25 and 43 on an existing 1.1.0 database, and is self-contained: it enables RLS + the `tenant_isolation` policy on its own tables and grants `app_rw` itself, so it does not depend on re-running 25. Idempotent. Refuses to run as `app_rw` (same guard as 43) because the backfill must see every tenant's roles. |
| D2 | Permission for workspace actions: **Apply** = `audits.edit` (it writes an audit answer) **and** `answer_library.view` (it reads an entry). **Save to library** = `answer_library.edit` **and** `audits.view`. **Suggest** = `answer_library.view`. | Each action needs both sides; a custom role can hold one without the other. |
| D3 | Custom (non-system) roles are not backfilled. | S1 names the system roles only. Custom roles get the module ticked by an admin on the Roles screen (the matrix is driven by `MODULES`, so it appears automatically). Legacy memberships with no `role_id` resolve through `SYSTEM_ROLES` in code, so they get it with no data change. |
| D4 | `responses.answer_library_entry_id` (nullable, composite FK) records that an answer came from the library. Cleared by `PUT …/responses/{qid}` only when the human actually changes value/comment/justification. | The issue's "small ALTER"; makes provenance queryable. Re-saving an unchanged applied answer should not lose provenance. |
| D5 | `source_note` (free text) on entries, plus `source_assessment_id` / `source_question_id` filled by save-to-library. | Issue scope lists "an optional source note (which audit or policy it came from)". |
| D6 | Webhook event `answer_library.approved` (data: entry id, title). | 1.2.0 is the integrations release; mirrors `document.approved`. Only approve emits: create/edit/retire stay activity-log only. |
| D7 | Activity log: `answer_library.created`, `.updated`, `.approved`, `.retired`, `.applied`, `.saved_from_response`. | Issue asks for create/approve/apply/retire. |
| D8 | Suggest returns APPROVED entries only: exact normalised question first (score 1.0), else token Jaccard ≥ 0.6 using `api/domain/mapping.toks`; top 5. Entry already applied to the question is hidden from the panel in the UI. | Issue: normalised match first, reuse the tokenizer, no LLM. |
| D9 | API tokens: no code change needed — token scopes come from `MODULES`, so `answer_library.view/edit` are grantable, and `require()` already accepts machine principals. Covered by a test. | |
| D10 | RETIRED is terminal and read-only (no un-retire in v1). | Keeps the state machine small; not asked for. |

## Data model

- `answer_library_entries` (id, tenant_id, title, question_text, question_norm, response_value,
  answer_text, na_justification, status DRAFT/APPROVED/RETIRED, source_assessment_id,
  source_question_id, source_note, approved_by_user_id, approved_at, retired_at,
  created_by_user_id, created_at, updated_at; `UNIQUE (id, tenant_id)`; N/A needs justification).
- `answer_library_controls`, `answer_library_evidence` — composite tenant FKs, like `evidence_controls`.
- `responses.answer_library_entry_id` + composite FK.
- RLS: ENABLE (never FORCE, see 25) + `tenant_isolation` policy on the three new tables; grants to
  `app_rw`. In `db/schema.sql` the existing RLS loop already covers them (it runs after all tables).
- Boot guard: `_REQUIRED_COLUMNS` gets `answer_library_entries.question_norm`,
  `answer_library_controls.entry_id`, `answer_library_evidence.entry_id`,
  `responses.answer_library_entry_id`. The RLS posture check refuses to start if the tables lack RLS.

## API (`api/routers/answer_library.py`)

- `GET /api/answer-library?status=&q=` (view) — list + per-status counts, controls (codes),
  evidence count, approver name.
- `POST /api/answer-library` (edit) — create DRAFT.
- `GET /api/answer-library/suggest?question=` (view).
- `GET /api/answer-library/{id}` (view), `PATCH` (edit; approved → draft; retired → 409).
- `POST /api/answer-library/{id}/approve` (edit; draft only), `/retire` (edit).
- `POST /api/assessments/{aid}/responses/{qid}/save-to-library` (D2).
- `POST /api/assessments/{aid}/responses/{qid}/apply-library` `{entry_id}` (D2) — approved only;
  overwrites value/comment/justification, new revision, sets `answer_library_entry_id`, links the
  entry's evidence (never unlinks), touches no other question.
- `GET …/responses/{qid}` additionally returns `library_entry` (id, title, evidence ids, applied by/at).
- Error handling per `api/CLAUDE.md` (business errors → chosen HTTPException; unexpected → loguru + generic 500).

## UI (follow `docs/ref-1.2.0/mockups/01–07`)

- Shell: "Answer library" under Audits, `NEW` badge, module `answer_library`. Route `/answer-library`
  wrapped in `RequireCan module="answer_library"`.
- `pages/audits/AnswerLibrary.tsx`: status chips with counts, search, table (Entry / Answer / Status /
  Controls / Evidence), retired rows dimmed, Viewer banner, "New entry" only with edit. Entry modal:
  editable for edit holders (Save changes / Approve / Retire), read-only with a lock note for viewers.
- Workspace drawer: "Suggested answers" panel (only when there are hits and the user can apply),
  Apply with no confirm, applied notice + provenance line, "linked by library" on evidence;
  "Save to library" link next to Save answer (edit holders, answered questions).

## Tests

- pytest `tests/test_answer_library.py`: CRUD/validation, state machine (draft→approved→edit→draft,
  retire), self-approval, suggest (exact/close/drafts/retired/tenant), apply overwrite + one question
  only + evidence + provenance, prefill path intact, library edits never rewrite audits, save-to-library,
  RBAC matrix (Admin/Editor/Viewer/no-permission → 403s), API token scopes, webhook emit, activity log,
  RLS (app_rw sees only its tenant), migration 28 idempotent + backfill on a 1.1.0-shaped DB.
- Playwright standalone `webui/e2e/73-answer-library.standalone.spec.ts`: own org, Editor/Viewer/no-perm users.
- Manual test cases `docs/testcases/28.md`, executed with Playwright against UI 18580 / API 18581.

## Run order

1. Apply migration 28 to `sr_auditrail_test_v120_28` (copy of staging at 1.1.0; backed up first) as
   the owner; verify backfill and RLS; start the dev stack.
2. Browser cases on 18580/18581. 3. Full pytest (rebuilds the DB from schema.sql — runs last-ish,
   then the DB is restored from the backup and migrated again so the dev stack shows real-shaped data).
4. `npx tsc --noEmit`. 5. Commit, push, PR, Development link.

## Final summary

- **PR:** https://github.com/CodeColla/audit_rail/pull/50 (`28-questionnaire-answer-library` → `staging`, "Closes #28"). Not merged.
- **What shipped:** the whole plan above. Re-ported by hand on top of staging 33f2832 instead of
  rebasing `old-1.1-local-28` (never pushed). Migration `db/migrations/28-answer-library.sql`
  (tables, RLS, grants, role backfill), new RBAC module `answer_library`, API router, workspace
  suggest/apply/save, library page, webhook `answer_library.approved`.
- **Tests:**
  - pytest full suite: **681 passed, 1 skipped** (26 new in `tests/test_answer_library.py`).
  - `npx tsc --noEmit`: clean.
  - Playwright standalone `73-answer-library.standalone.spec.ts`: 15/15. Whole standalone project 20/20 (UI 18582 / API 18583).
  - Browser pass on the dev stack (UI 18580 / API 18581): TC-01..TC-15 PASS; TC-16 (migration by hand) PASS. Details at the bottom of `docs/testcases/28.md`.
  - Not run: the seeded `chromium` Playwright project (needs `audit_rail_e2e`).
- **Bugs found and fixed while testing:** drawer showed stale text after Save + Apply in the same
  second; stop-word-only rewordings labelled "Exact question match"; control chips wrapping.
- **Database:** only `sr_auditrail_test_v120_28`. pytest rebuilt it; it was then restored from a
  pre-#28 dump and upgraded with migration 28 again. It now holds the 1.1.0 data plus #28 and the
  test organisations the browser runs signed up.
- **Development link:** **NOT linked.** `closedByPullRequestsReferences` is empty and there is no
  `CONNECTED_EVENT` ("Closes" does not auto-link for a non-default base). The branch is linked
  (`linkedBranches`) and PR #50 appears only as a cross-reference. GitHub has no public API to
  connect a PR to an issue, so **Sumit: please link PR #50 in the issue's Development sidebar.**
- **Left for Sumit:**
  1. Link PR #50 to #28 in the UI (above).
  2. Open questions in the PR: custom roles not backfilled; Retired is terminal; only `approved`
     emits a webhook; migration 28 goes after 43 in the future 1.2 deploy checklist.
  3. Apply migration 28 by hand (as the owner) to dev, `audit_rail_e2e` and, separately, prod.
  4. Two untracked files in this clone that I was not permitted to delete (never committed):
     `webui/e2e/72-answer-library.spec.ts.old-1.1` (ported to `73-answer-library.standalone.spec.ts`)
     and `webui/playwright.devstack.tmp.config.ts` (temporary config for the dev-stack browser pass).
     Safe to delete.
  5. Commit author is `Claude <noreply@anthropic.com>` (as on the old #28 branch). A per-commit
     author as `sumit.t` was blocked by the permission system, and no git identity is configured
     in this clone. The work went in as one commit instead of the planned four.
