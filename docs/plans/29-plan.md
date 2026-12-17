# Plan — #29 Policy template library, readiness report and SoA (1.3.0)

Branch `29-policy-templates-readiness-soa`, based on `origin/staging` 4ca5360 (1.2.0). PR into
`staging`. Brief: `watchdog-1.3.0/briefs/29.md`. Issue: CodeColla/audit_rail#29 plus the release owner's
decision comment of 17 Dec 2026. Release plan: `docs/ref-1.3.0/PLAN.md` section "#29".
Mockups 01–04 (`docs/ref-1.3.0/mockups/`).

## Binding decisions (release owner, issue comment + brief)

| # | Decision | Where it lands |
|---|---|---|
| S1 | Built-in starter set written by us for ISO 27001, SOC 2 and RBI-IT: 15 templates (information security, access control, password/authentication, backup, incident response, business continuity, vendor security, acceptable use, retention and disposal, change management, cryptography, logging, secure development, HR security, physical security), tagged to clauses. Original wording only. | `api/domain/policy_templates.py` (code catalogue) |
| S2 | Readiness report and SoA download as **PDF and DOCX** with the existing renderers. | `render.render_pdf` / `docx_export.render_docx`, HTML body |
| S3 | **SoA for every framework**, not ISO only: per clause applicable or not, justification, implementation status, reason for inclusion. Tested for ISO 27001, SOC 2, RBI-IT and an organisation-defined framework. | one SoA per framework; per-clause columns on `applicability_statements` |
| S4 | Policy templates are a **tab under Documents**; readiness report and SoA sit on the framework (Certifications) screens as in the mockups. | `Documents.tsx` tab bar, `Frameworks.tsx`, new `Soa.tsx` |
| S5 | Email stays off; nothing here sends mail. | no mail code touched |
| S6 | Any view changed or added gets `security_invoker = true` and goes on the #55 boot-check list. | I add **no** view and change none, so `_INVOKER_VIEWS` is untouched: "merge after #55" |

## My decisions (explained in the PR)

| # | Decision | Why |
|---|---|---|
| D1 | Templates are `documents` rows with `document_type = 'TEMPLATE'` (as PLAN.md proposes), holding a v1.0 draft with the text. Editing a template's text uses the normal document editor; deleting uses the normal delete. | Reuses the editor, rendering, activity and RLS that documents already have; no second document store. |
| D2 | Built-ins are a code catalogue copied into the organisation: automatically at **signup** (the owner's people row exists then) and on demand with **Load starter templates** (idempotent through `documents.template_source_key`, unique per tenant). Organisations created through "create another organisation" use the button. | Same pattern as the control library and framework seeds. No cross-tenant rows. |
| D3 | **Use template** creates a normal POLICY draft v1.0 with the template text, `[Organisation name]` filled with the organisation's name, owner = the caller's linked person (or a chosen owner), and `documents.created_from_document_id` pointing at the template (FK `ON DELETE SET NULL`). It then follows the existing approval and publish rules. | Templates are starting text: later template edits or deletion never touch derived documents. |
| D4 | **Save as template** works on a document with a published version (not a template). It copies the published content into a new TEMPLATE; clause tags default to the clauses of the controls linked to that policy. | Issue scope. Auto-tagging keeps the framework filter useful without a tag editor. |
| D5 | The document list (`GET /documents`) leaves TEMPLATE rows out unless `document_type=TEMPLATE` or `include_templates=true` is asked for. | 15 seeded templates must not flood "All documents" or change its empty state. |
| D6 | RBAC: templates use the existing **`documents`** module (view = browse/preview, add = use/load/save-as-template; edit/delete through the existing document routes). The readiness report uses **`controls.view`** like the on-screen readiness. The SoA gets a **new module `soa` (view, edit)**: Super Admin all (code), Admin and Editor view+edit, Viewer view; backfilled into every organisation's system roles by migration 29; custom roles untouched (ticked on the Roles screen). API-token scopes follow from `MODULES`. | Deciding applicability is a formal ISMS sign-off that organisations often give to fewer people than "edit controls"; templates are documents and need no new gate. |
| D7 | One SoA per framework, created on first open (`UNIQUE (tenant_id, framework_id)`). Per clause: `applicable` + `justification` (required when not applicable, enforced by `as_na_needs_reason` and a clear 400 first), new `implementation_status` (NOT_STARTED / PLANNED / PARTIAL / IMPLEMENTED, nullable: when empty the API shows a suggestion from readiness — covered → IMPLEMENTED, stale → PARTIAL, uncovered → NOT_STARTED — marked as suggested), `updated_at`, `updated_by_user_id`. Reason for inclusion is read from `v_soa_reason_for_inclusion` (risk, legal, contractual, business). | S3. Suggested status makes a 100-clause SoA usable on day one without inventing data. |
| D8 | SoA downloads: `GET …/soa/export.pdf|.docx` (soa.view) renders the current state. **Export SoA** `POST …/soa/snapshot?format=` (soa.edit) also stores the snapshot as a `documents` row (`document_type='SOA'`, `write_mode='GENERATED'`, `generator_key='soa'`), linked from `statements_of_applicability.document_id`: a new DRAFT version each time (or the open draft is refreshed), so it can go through the normal approval and publish flow in Documents. 409 while a snapshot is in approval. | PLAN.md "stores a snapshot as a document". Publishing needs approval by DB trigger, so the snapshot is a draft. |
| D9 | `uq_one_generator_doc` (one live generated document per generator) now excludes `soa`, because each framework has its own SoA document. | S3 would otherwise fail on the second framework. |
| D10 | Readiness endpoint stays the source of truth with the same three states; it gains additive fields per clause: newest evidence date + freshness, and `suggested_templates` (templates tagged to the clause, each `in_use` / `draft` / `missing`). The report is built from the same function, so its counts always equal the screen. | Issue: "report matches the on-screen counts". |
| D11 | Deleting a framework first deletes its SoA (the FK is RESTRICT and would otherwise 500). The SoA document survives (archive it in Documents). | Found while reading `delete_framework`. |
| D12 | Webhook event `soa.exported` (framework, SoA, document, version). Activity: `policy_template.builtins_loaded`, `.used`, `.saved_from_document`, `framework.readiness_report_downloaded`, `soa.clause_updated`, `soa.exported`. | Same patterns as `document.published` / #28. |

## Data model — `db/schema.sql` + `db/migrations/29-policy-templates.sql`

- `documents.template_source_key text NULL`; partial unique index `(tenant_id, template_source_key)`.
- `documents.created_from_document_id text NULL`, FK `(created_from_document_id, tenant_id)` →
  `documents (id, tenant_id) ON DELETE SET NULL (created_from_document_id)`; index.
- `policy_template_clauses (tenant_id, document_id, clause_id, created_at)`, PK (document_id,
  clause_id), composite FKs with CASCADE. RLS ENABLE (not FORCE, like 25/28) + `tenant_isolation`
  policy + grants to `app_rw`.
- `applicability_statements.implementation_status` (CHECK, nullable), `.updated_at`,
  `.updated_by_user_id` (FK users, SET NULL).
- `statements_of_applicability.last_exported_at`, `.last_exported_by_user_id`;
  unique index `uq_soa_framework (tenant_id, framework_id)`.
- `uq_one_generator_doc` recreated with `generator_key <> 'soa'`.
- RBAC backfill of `soa` into Admin/Editor (view, edit) and Viewer (view) system roles.
- Migration: owner-only guard (like 28), idempotent, PostgreSQL 15+ not needed (no views).
- `_REQUIRED_COLUMNS`: the two documents columns, `policy_template_clauses.document_id`,
  `applicability_statements.implementation_status`, `statements_of_applicability.last_exported_at`.
- No view added or changed. `v_soa_reason_for_inclusion` is read only with `tenant_id` and
  `soa_id` filters, so it is correct both before #55 (owner rights) and after (invoker + RLS).

## API

- New `api/routers/policy_templates.py` (prefix `/policy-templates`):
  `GET ?framework=&q=` (list + chip counts + `builtins_missing`), `GET /{id}` (with HTML),
  `POST /load-builtins`, `POST /{id}/use` (`{title?, owner_person_id?}` → new draft),
  and `POST /documents/{id}/save-as-template` (`{title?, description?}`).
- `api/routers/frameworks.py`: readiness refactored into `_readiness()`, extra fields (D10);
  `GET /{id}/readiness.pdf`, `GET /{id}/readiness.docx`; `delete_framework` clears the SoA.
- New `api/routers/soa.py` (prefix `/frameworks`): `GET /{id}/soa`,
  `PATCH /{id}/soa/clauses/{clause_id}`, `GET /{id}/soa/export.pdf|.docx`,
  `POST /{id}/soa/snapshot?format=pdf|docx`.
- Report HTML built in `api/domain/reports.py` (escaped, one table per section) and handed to the
  existing renderers. Error handling per `api/CLAUDE.md` (chosen 4xx messages, loguru + generic 500).

## UI (mockups 01–04)

- Documents: link-style tab bar **All documents · Policies · Procedures · Templates**
  (`?tab=templates`). Templates tab (`PolicyTemplates.tsx`): search, framework chips with counts
  plus "Our templates", cards (Built-in/Ours badge, summary, framework + clause chips, "In use: …" /
  "Not used yet", Preview, Use template), empty state + **Load starter templates**, **Save a policy
  as template** dialog. Preview dialog: rendered text with placeholders highlighted, frameworks,
  clauses, source, "already in use" note, Use template, and "Edit template" for document editors.
  Viewer: browse and preview only, with a view-only note. No `documents.view`: "Not allowed".
- Framework page: summary cards (Clauses, Covered %, No current proof, Not mapped), existing filter
  chips, clause table with State, Mapped controls, Suggested policy template; **SoA** button
  (soa.view) and **Download report** split button (PDF / DOCX).
- New `/frameworks/:id/soa` (`Soa.tsx`): summary (applicable / not applicable / progress / status
  Draft · In approval · Published), last export card, table Ref · Clause · Applicable toggle ·
  Justification · Implementation · Reason for inclusion. Switching to "No" asks for a justification
  inline and saves only with one. **Export SoA** (PDF/DOCX) for soa.edit; **Download** for viewers.
  Read-only for viewers; "Not allowed" without soa.view.

## Test plan

**pytest** (`tests/test_policy_templates.py`, `tests/test_readiness_soa.py`):
- catalogue: 15 templates, every clause tag resolves to the seeded frameworks, no duplicate keys.
- signup seeds the starter set; load-builtins twice → no duplicates; reload after deleting one.
- list/filter by framework and `q`; "Our templates" count; documents list hides templates by default.
- use: copies content, fills organisation name, sets pointer, POLICY v1.0 draft, approval and
  publish still enforced; template edit/delete leaves derived documents unchanged (pointer → NULL).
- save-as-template: needs a published version, copies published content, auto clause tags.
- readiness report: PDF parses (`%PDF`, text contains counts), DOCX opens with python-docx, counts
  equal `GET /readiness`; suggested templates in_use / draft / missing.
- SoA for ISO 27001, SOC 2, RBI-IT and an organisation-defined framework: created on first read,
  one per framework, not-applicable without justification → 400, implementation status + suggestion,
  reasons from the view (risk / legal / contractual / business), export PDF + DOCX parse, snapshot
  stores a GENERATED SOA document (new version per export, 409 while in approval), second framework
  snapshot works (D9), webhook `soa.exported` queued, framework delete with an SoA works.
- RBAC: Viewer reads templates/readiness/SoA, 403 on use/load/save/patch/snapshot; a custom role
  without `soa` gets 403 on SoA; no-permission member 403 everywhere; API token scopes `soa.*`.
- RLS: as `app_rw`, tenant B never sees A's templates, clause tags or SoA (404); new table has RLS;
  SoA read still works with `v_soa_reason_for_inclusion` switched to `security_invoker` (as #55 will).
- migration 29: refuses as app_rw; creates everything on a DB without it; backfill system roles
  only; idempotent; boot guard names the file.

**Playwright standalone** `webui/e2e/74-policy-templates-soa.standalone.spec.ts`: own org (Super
Admin) plus Editor, Viewer and no-permission members; one test per manual test case.

**Manual test cases** `docs/testcases/29.md`, executed with Playwright against the dev stack
(UI 18640 / API 18641) as Super Admin, Editor (admin/editor), Viewer and no-permission; results per
TC and role at the bottom.

**Suites:** full pytest, `npx tsc --noEmit`, full Playwright (standalone project on 18642/18643;
the seeded `chromium` project as far as this box allows — reported honestly).

## Run order

1. Schema + migration; apply migration 29 by hand to `sr_auditrail_test_v130_29` rebuilt at the
   staging schema (upgrade path), check backfill/RLS, start the dev stack.
2. API + tests, UI, standalone spec. 3. Full pytest (rebuilds the DB), tsc, Playwright.
4. Rebuild the DB, browser pass on 18640/18641 per role. 5. Commit, push, PR into `staging`,
   Development link check, final summary below.

## Final summary

- **PR:** https://github.com/CodeColla/audit_rail/pull/59 (base `staging`, head
  `29-policy-templates-readiness-soa`, mergeable). Not merged. Body has "Closes #29".
- **Development link:** issue #29 has the branch `29-policy-templates-readiness-soa` as a
  linked branch (GraphQL `linkedBranches`). `closedByPullRequestsReferences` is **empty**:
  GitHub only honours closing keywords for PRs into the default branch (`main`), so PR #59 into
  `staging` is not listed as closing #29 and will not close it on merge. It needs a manual link
  in the issue's Development sidebar, or #29 closed by hand when the release reaches `main`.
- **Tests**
  - pytest, full suite: 743 passed, 1 skipped (environmental, predates this branch). 39 new
    tests (`test_policy_templates.py` 22, `test_readiness_soa.py` 17).
  - `npx tsc --noEmit`: clean.
  - Playwright standalone project (UI 18642 / API 18643, own DB): 45/45, including
    `74-policy-templates-soa.standalone.spec.ts` (17 tests = TC-01…TC-17).
  - Playwright seeded `chromium` project: not run. `auth.setup` needs the seeded login and
    `seed_e2e.py` refuses a database name without "e2e" (1 setup failure, 279 not run). The
    affected specs were grepped for selectors this change could break: none.
  - Browser, dev stack (UI 18640 / API 18641): 17/17 as super admin, admin, editor, viewer and
    no-permission; per-TC and per-role table in `docs/testcases/29.md`.
  - Migration TC-18 by hand: 1.2.0 database → migration twice as owner → refused as app_rw
    → new API boots, old organisation loads templates and gets SoAs.
- **Merge order:** merge **after #55 (PR #57)**. No rebase needed: this PR touches neither
  the same views nor `_INVOKER_VIEWS`. A trial merge onto `55-view-security-invoker` is clean (the
  `.gitignore` `/vault/` line was made identical to #57's), and on the merged tree #55's and
  #29's tests pass (83 passed).
- **`vault/`:** ignored with `/vault/` in `.gitignore`, as the release owner asked; never committed.
- **Left for the release owner**
  1. Hand-run `db/migrations/29-policy-templates.sql` as the schema owner on dev,
     `audit_rail_e2e` and (separately) prod before deploying the API. Only my own test database
     was migrated from this session.
  2. Decide whether existing prod organisations should get the starter templates seeded by a
     one-off script instead of the *Load starter templates* button.
  3. A compliance read of the 15 template texts before release.
  4. Link PR #59 to #29 in the Development sidebar (see above).
  5. Commits are authored as `Claude <noreply@anthropic.com>`: the clone has no git identity
     and committing under a person's name was not allowed.
