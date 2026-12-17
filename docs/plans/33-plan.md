# Plan — #33 Public trust page with optional NDA gate (1.3.0)

Branch `33-public-trust-page`, based on `origin/staging` 4ca5360 (1.2.0). PR into `staging`.
Brief: `watchdog-1.3.0/briefs/33.md`. Issue: CodeColla/audit_rail#33 (body + Sumit's decision
comment of 17 Dec 2026). Release plan section "#33" in `docs/ref-1.3.0/PLAN.md`. Mockups 09, 10.

## Binding decisions (Sumit, 17 Dec 2026)

| # | Decision | Where it lands |
|---|---|---|
| S1 | Anyone with the link to `/trust/{slug}` sees PUBLIC documents; PRIVATE ones are listed by title with **Request access**. | `GET /api/trust/{slug}`, `webui/src/pages/trust/TrustPage.tsx` |
| S2 | NDA = click-through typed-name signature through the existing signing engine (`signing_tokens.purpose = 'NDA'`). | `api/routers/signing.py` learns NDA tokens; `/sign/:token` renders them |
| S3 | Staff approve every grant; a grant can carry an expiry date; expired grants stop working. | `POST /api/org/trust/requests/{id}/grant {expires_on}`; access route checks expiry |
| S4 | Relax the DB rule: no NDA signature needed when the organisation has no NDA configured; still required when one is. | Migration 33: drop CHECK `tcda_grant_needs_nda`, add CHECK `tcda_grant_needs_ts` + trigger `tcda_nda_gate` |
| S5 | Trust page settings and the access-request queue live under **Admin**. | Sidebar admin footer: **Trust page** → `/admin/trust` |
| S6 | Email stays off in prod. NDA-link and "access granted" templates behind the existing switch; while off, staff copy links. | `email_templates.trust_nda_link/trust_access_granted`; copy-link modals in the queue |

## My decisions (explained in the PR)

| # | Decision | Why |
|---|---|---|
| D1 | New RBAC module `trust_center` with `view`, `edit`, `approve`. Admin: all three. Editor: view + approve (works the queue, cannot change settings or publish). Viewer: view (read-only settings and queue). Super Admin: all (code). Backfilled into every organisation's system roles by migration 33; custom roles untouched. API-token scopes come from `MODULES`, so `trust_center.*` is grantable to tokens with no extra code. | The page publishes to the internet, so changing it is an admin act (like `org.edit`), but answering requests is day-to-day compliance work. A module of its own lets a custom role do one without the other. |
| D2 | Document visibility: `trust_visibility` in `DocumentIn`/`DocumentPatch` and returned in detail. NONE/PRIVATE need `documents.edit`; **PUBLIC needs `documents.publish`** too. Default stays NONE. | Release plan RBAC note. Making a document downloadable by anyone is a publishing act. |
| D3 | **The NDA signing link is never shown to the requester on screen.** With mail on it is emailed to the address they typed; with mail off staff use **Copy NDA link** in the queue (re-issues a fresh token, revokes older ones, shows it once) and send it themselves. | Showing it on screen would let anyone sign an NDA in someone else's name with an address they don't own. Delivery to the stated address is the only identity check a login-less flow has. Mockup 10 says "We will email you a signing link". |
| D4 | Access link for a granted visitor: random 256-bit token, **sha256 stored in new nullable column `trust_center_document_access.access_token_hash`** (unique). Shown once to staff on grant (copy) and emailed if mail is on; **Copy new link** rotates it (the old link stops working). Expiry = the grant's own `expires_at`; no separate token expiry column. | Release plan option 1 ("simpler"). Same hash-only discipline as `signing_tokens`. |
| D5 | Public responses never contain database ids. Documents are addressed by an opaque `ref` = HMAC(server key, tenant id + document id) truncated to 22 chars; the route resolves it by comparing against the tenant's trust-visible documents. | Brief: "never expose internal IDs that allow enumeration". |
| D6 | Tenant scope for public routes comes from two SECURITY DEFINER functions, like `signing_token_tenant`: `trust_center_tenant(p_slug)` (tenant id only when the page is **published**) and `trust_access_tenant(p_hash)` (tenant id for an access-token hash). EXECUTE revoked from PUBLIC, granted to app_rw. Added to `_REQUIRED_FUNCTIONS`. Unknown and unpublished slugs give the same 404 body. | `trust_center` is RLS-protected and the tenant is unknown before lookup. |
| D7 | NDA gate trigger `tcda_nda_gate()` is SECURITY DEFINER: on INSERT, or on UPDATE that moves status **to** GRANTED, it refuses when `nda_signature_id` is NULL and the trust page has an `nda_document_id`. Ordinary updates of an existing grant (download count, revoke) are not re-checked. | A trigger running as app_rw that could not see the trust_center row (no scope) would read "no NDA" and fail open. Definer reads exactly one row by key. |
| D8 | Grants made while no NDA was configured keep working after an NDA is added (staff can revoke). Changing the NDA document, or publishing a new version of it, revokes live NDA tokens (the signer must sign the current text). | The signing token has no version column; revoking on change keeps "token version = current published version" true without a schema change. |
| D9 | Rate limiting: in-process sliding windows. Request access: 5 per 10 min per client IP per page and 60 per hour per page (backstop that IP spoofing cannot bypass); max 200 REQUESTED rows per page. Public page / downloads / access reads: 60 per minute per IP. 429 with `Retry-After`. A repeat request for a live (document, email) pair answers the same 202 and creates nothing (no enumeration of who asked). Field caps: name 120, company 160, email 254 (validated). | No limiter exists in the repo; one process per container in prod. Documented as best-effort per process. |
| D10 | Only the **current published version** of an ACTIVE document with visibility PUBLIC (or PRIVATE + live grant) is served, as the stored PDF from publish. Unpublishing the page stops every public route, access links included. Never serves drafts, archived docs, NONE docs or evidence files. | Release plan public-surface rules. |
| D11 | Certifications summary: framework name + a status word only — "Ready" when every clause has an applicable control, "In progress" otherwise, skipped when the framework has no clauses. Controlled by new column `trust_center.show_certifications` (default true; the page itself starts unpublished). | Mockup 10; release plan "names and status only, no clause detail". Toggle because an organisation may not want to show a framework it is not pursuing. |
| D12 | Intro is plain markdown rendered client-side with `react-markdown` (no raw HTML plugin, so HTML is escaped and `javascript:` links are dropped). Capped at 5 000 chars. | "Escape and sanitise intro markdown." |
| D13 | Webhooks: `trust_access.requested`, `trust_access.granted`, `trust_access.revoked` (data: request id, document id, status, expiry — **no requester name or email**). | 1.2.0 webhook pattern; keeps external PII out of third-party receivers. |
| D14 | Activity log: `trust.settings_updated`, `trust.published`, `trust.unpublished`, `trust.access_requested` (actor NULL), `trust.nda_link_issued`, `trust.nda_signed` (actor NULL), `trust.access_granted`, `trust.access_rejected`, `trust.access_revoked`, `trust.access_link_rotated`, `trust.document_downloaded` (actor NULL, public and private). `document.updated` carries `trust_visibility` changes. | Issue asks for publish/grant/reject/revoke. |
| D15 | Slug: 3–60 chars, `[a-z0-9-]`, no leading/trailing hyphen, not a reserved word (`admin`, `api`, `access`, …). Taken → 409. Default suggestion = tenant slug. | Unique across tenants (existing UNIQUE). |
| D16 | Expiry is a date (`expires_on`, YYYY-MM-DD); stored as `<date>T23:59:59Z`; must be today or later. No expiry allowed (grant lives until revoked). | Decision S3: "can carry". |

## Data model (`db/migrations/33-trust-center.sql`, mirrored in `db/schema.sql`)

- `trust_center.show_certifications boolean NOT NULL DEFAULT true`.
- `trust_center_document_access.access_token_hash text` + `UNIQUE` partial index where not null.
- Drop CHECK `tcda_grant_needs_nda`; add CHECK `tcda_grant_needs_ts (status <> 'GRANTED' OR granted_at IS NOT NULL)`.
- `tcda_nda_gate()` SECURITY DEFINER trigger function + `trg_tcda_nda_gate` BEFORE INSERT OR UPDATE.
- `trust_center_tenant(text)`, `trust_access_tenant(text)` SECURITY DEFINER; REVOKE PUBLIC; GRANT app_rw.
- RBAC backfill: `trust_center` view/edit/approve → Admin; view/approve → Editor; view → Viewer (system roles).
- No new tables (RLS on the two trust tables exists since #25; checked by the boot posture check). No new views (so nothing to add to `_INVOKER_VIEWS`).
- Owner guard (refuses as app_rw, like 28). Safe to run twice. Tested on my DB and on the KIAM copy.
- **No existing migration is edited** (release owner, mid-sprint): `25-row-level-security.sql` stays as it
  shipped. Every #33 change lives in `33-trust-center.sql` plus the matching `db/schema.sql` text. A fresh
  build gets the app_rw grants because `scripts/init_db.py` and `tests/conftest.py` run 33 right after 25,
  for the same reason they already run 25 (the grants need the app role to exist).
- Boot check: `_REQUIRED_COLUMNS` += `trust_center.show_certifications`, `trust_center_document_access.access_token_hash`; `_REQUIRED_FUNCTIONS` += the two functions.

## API

New `api/routers/trust_center.py` with two routers.

Member (`/api/org/trust`, mounted with the tenant routers):
- `GET /org/trust` (trust_center.view) — settings (or unsaved defaults), NDA candidates (active docs with a published version), trust documents table (active docs with a published version + visibility), counts, `mail_enabled`.
- `PUT /org/trust` (trust_center.edit) — slug, headline, intro, nda_document_id, is_published, show_certifications.
- `GET /org/trust/requests?status=` (trust_center.view) — queue rows: requester, company, email, document, NDA state, status, expiry, downloads.
- `POST /org/trust/requests/{id}/nda-link` (approve) — fresh NDA link, shown once; emailed if mail on.
- `POST /org/trust/requests/{id}/grant {expires_on?}` (approve) — 409 if NDA configured and unsigned; returns access link once; emailed if mail on.
- `POST /org/trust/requests/{id}/reject {reason}` (approve); `POST …/revoke` (approve); `POST …/access-link` (approve, rotate).

Public (`/api/trust`, mounted next to `signing`):
- `GET /trust/{slug}` — org name, headline, intro, certifications, public docs, private titles, `nda_required`.
- `GET /trust/{slug}/documents/{ref}/download` — PUBLIC only.
- `POST /trust/{slug}/requests` — `{document_ref, name, company, email}` → 202 generic.
- `GET /trust/access/{token}` and `GET /trust/access/{token}/download` — granted visitor.
- `GET/POST /api/sign/{token}` extended for `purpose = 'NDA'` (signer_person_id NULL, signer_label = email, file_sha256 = NDA version hash, sets `nda_signature_id`). Image route accepts NDA tokens too.

Documents: `trust_visibility` on create/patch/detail/list.

## UI (mockups 09–10)

- `/admin/trust` (Admin footer link **Trust page**, visible with `trust_center.view`): settings card (public address, published toggle, headline, NDA document, intro, show certifications), **Preview page**, **Save**; "Documents on the trust page" table with a visibility select per published document; "Access requests" queue with status filter chips and Grant (expiry date) / Reject (reason) / Revoke / Copy NDA link / Copy new link; copy-link modal with a mail-off note. Read-only for Viewer; Editor sees settings read-only but works the queue.
- `/trust/:slug` public standalone page (no Shell, plain `fetch`): header with org initials + name, headline, intro, certifications cards, Public documents (Download), Private documents (Request access → modal: name, company, work email, NDA note → "Request received" state).
- `/trust/:slug/access/:token` public: document title, expiry, Download, clear messages for expired / revoked / unknown links.
- `/sign/:token` shows an NDA variant ("NDA signature", "on behalf of <company>", for document <title>).
- Document detail → Details: "Trust page" row and a select in Edit details.

## Test plan

**pytest** (`tests/test_trust_center.py`, two organisations, app runs as app_rw):
1. Settings: GET defaults, PUT valid, slug validation (bad chars, reserved, taken by other org → 409), NDA doc must be own + published, intro cap.
2. RBAC: Viewer GET 200 / PUT 403 / grant 403; Editor PUT 403, grant 200; Admin all; API token with `trust_center.view` only.
3. Visibility: create/patch `trust_visibility`; PUBLIC needs `documents.publish`; bad value 400; default NONE.
4. Public page: unpublished → 404; unknown slug → same 404; published shows PUBLIC docs and PRIVATE titles only; NONE/draft-only/archived docs never listed; no ids in the payload (no UUID pattern anywhere in the JSON); certifications toggle.
5. Public download: PUBLIC → PDF 200 + download_count/activity; PRIVATE ref → 404; NONE → 404; other tenant's ref under this slug → 404.
6. Request access: 202; duplicate live (doc, email) → 202, no new row; bad email 422; PUBLIC/NONE doc ref → 404; rate limit → 429; pending cap.
7. NDA flow: with NDA configured, grant before signature → 409 (API) and the DB trigger refuses a direct UPDATE; NDA link → GET /sign shows kind NDA; POST signs, `electronic_signatures` row has NULL person, label = email, sha = NDA version; token single-use; grant then succeeds.
8. No NDA configured: grant without signature succeeds (relaxed rule), at DB level too.
9. Access link: download works and counts; revoke → 410; expired (backdated) → 410; rotate → old 404, new 200; page unpublished → 404; document set back to NONE → 404.
10. Reject with reason; revoke only GRANTED; grant only REQUESTED; expiry in the past → 400.
11. Cross-tenant: org B's staff can't see/grant org A's requests (404); org B's slug never serves org A's docs; access token from A cannot be used under B; requests list isolated.
12. RLS: with no tenant scope app_rw sees 0 trust rows; definer functions return NULL for unpublished slug; EXECUTE not granted to PUBLIC.
13. Email: with a RecordingAdapter, request (NDA configured) enqueues the NDA mail; grant enqueues "access granted"; with mail off nothing is queued.
14. Webhooks: requested/granted/revoked events emitted without email.
15. Migration: run 33 twice on a schema built from the 1.2.0 shape (old CHECK present), assert columns/functions/trigger/backfill, then schema equivalence for the touched objects.

**Playwright standalone** (`webui/e2e/74-trust-page.standalone.spec.ts`): one test per TC in `docs/testcases/33.md`, signing up its own org with Editor and Viewer logins, publishing documents through the API, then driving the UI as Super Admin, Editor, Viewer and an anonymous context. Expiry is set up by backdating the grant through a tiny Python call against the test DB (hooks stay off).

**Manual cases**: `docs/testcases/33.md` (TC-01 …), results per TC and per role at the bottom.

**Full runs**: full pytest, `npx tsc --noEmit`, full Playwright (chromium project on the seeded e2e DB is not available here — see the results for what ran), plus the spec against the dev stack 18700/18701 and standalone 18702/18703.

## Run order / deploy

Run `33-trust-center.sql` as the schema owner, after 55 (recommended order: 55, 29, 31, 33, 32), before the new API starts; the boot check refuses otherwise. No data migration beyond the RBAC backfill. Mail stays off.

## Merge order

After #55 (defence in depth for the public routes). Shares `api/core/permissions.py`, `api/main.py`, `Shell.tsx`, `App.tsx`, `db/schema.sql`, `api/core/webhooks.py` with #29/#31/#32: expect small textual conflicts there.

## Final summary

- **PR**: https://github.com/CodeColla/audit_rail/pull/58 (`33-public-trust-page` → `staging`, "Closes #33"). Not merged.
- **Development link**: **PR not linked as closing.** GraphQL `closedByPullRequestsReferences` for #33 is empty and PR #58's `closingIssuesReferences` is empty: GitHub only honours closing keywords on PRs into the default branch (`main`), and this PR targets `staging`. The branch *is* linked: `linkedBranches` on #33 lists `33-public-trust-page`. Merging into staging will not close #33; it closes when staging → main carries the keyword, or by hand.
- **Tests**:
  - pytest full suite: 738 passed, 1 skipped (34 new in `tests/test_trust_center.py`).
  - `npx tsc --noEmit`: clean.
  - Playwright `74-trust-page.standalone.spec.ts`: 20/20 on the dev stack (18700/18701) and in the standalone project (18702/18703). Standalone project total: 48/48.
  - Full Playwright: the `chromium` project's 282 tests did not run. Its `auth.setup.ts` needs the seeded e2e user, `seed_e2e.py` refuses databases without "e2e" in the name, and hooks are off. This is environmental, not caused by #33.
- **Per role (browser)**: Super Admin, Admin, Editor, Viewer and Anonymous all pass (details in `docs/testcases/33.md`).
- **Migration**: `33-trust-center.sql` ran three times on `sr_auditrail_test_v130_33` and on the KIAM 1.2.0 copy (no change after the first run) and is refused as `app_rw`. The API boots on KIAM after it. Migration 25 is untouched.
- **Merge order**: after #57 (#55). A trial merge with #57 is clean (shared `.gitignore` line, `api/main.py`, `db/schema.sql`). Migration run order: 55, 29, 31, 33, 32.
- **Release owner's mid-sprint instructions**: migration 25 reverted, every DB change moved into 33 + `schema.sql`; `/vault/` added to `.gitignore` as in #57.
- **Left for Sumit**: the open questions in the PR. They cover:
  - per-process rate limits
  - silent rejections
  - the "Ready" bar for certifications
  - NDA link lifetime and revocation behaviour
  - date-based expiry (end of day UTC)

  Also run `bash e2e.sh` on the usual e2e stack before release, and decide how #33 gets closed, since the PR targets staging.

## Final summary (trust gaps)

Release owner task, Sumit approved 17 Dec 07:48 IST: two trust-page gaps fixed on `33-public-trust-page` (PR #58). Not merged, and staging was not merged in.

- **(a) X-Forwarded-For spoofing.**
  - New `api/core/client_ip.py`, used by `_ip()`. Forwarded headers count only when the peer is in `FORWARDED_ALLOW_IPS` (IPs or CIDRs; default `127.0.0.1`; `*` and junk entries are ignored with a warning). The client is then the right-most `X-Forwarded-For` hop that is not itself a trusted proxy.
  - When uvicorn has already rewritten the client (a port-0 client), the header is walked again with our list, so even uvicorn started with `*` cannot let a forged left-most value pick the bucket.
  - Docker CMD default is now `${FORWARDED_ALLOW_IPS:-127.0.0.1}`; `api.env.example` uses `127.0.0.1` with guidance.
  - `_docker/README.md` explains the address to use: the network gateway for host nginx, the network CIDR when the UI container forwards `/api`, or the remote nginx's address. nginx must send `X-Forwarded-For $proxy_add_x_forwarded_for` and `X-Real-IP $remote_addr`.
- **(b) TRUST_LINK_SECRET.**
  - Refs are keyed by it alone, with no JWT fallback. Rules: 32+ characters, not a repo placeholder, not the JWT_SECRET value.
  - Without it: publishing is refused (409, clear text); all public trust routes, access links included, answer 404 as if unpublished; the admin page shows a red "Publishing is unavailable" banner and disables the toggle.
  - Startup refuses while any page is published, via the new SECURITY DEFINER `trust_center_any_published()`. It is in migration 33 and `schema.sql`, EXECUTE for app_rw only, and added to `_REQUIRED_FUNCTIONS`.
  - Set in `tests/conftest.py` and the Playwright webServer env. Documented in `.env.example`, `_docker/env/api.env.example`, `_docker/README.md`, and a 1.3.0 addendum in `docs/deploy/1.1-release-checklist.md`.
- **Commits**:
  - `a71a99d`: code and tests
  - `c59601c`: deploy files and docs
  - the commit adding this section: test cases and plan
- **Tests**:
  - Full pytest: **747 passed, 1 skipped**. That is 9 new trust tests:
    - a spoofed XFF from an untrusted peer
    - a trusted proxy plus a spoofed left-most value
    - the client-IP rules, including uvicorn `*`
    - deploy defaults
    - the secret rules and shipped samples
    - publishing refused
    - public routes 404
    - refs independent of JWT_SECRET
    - startup refusal (unit, and the real lifespan)
  - `npx tsc --noEmit`: clean.
  - Playwright standalone project on 18702/18703 against my DB: **49/49**, including new TC-21 (the admin banner).
- **Migration 33** re-run twice each on my DB and the KIAM copy: the new function is present, definer, app_rw only.
  - KIAM boots without the secret, since it has no published page; it logs a warning.
  - A real start on my DB with a published page and no secret exits with code 3 and the clear message.
- **Release handoff**:
  - Set `TRUST_LINK_SECRET` (a new `openssl rand -hex 32`, not JWT_SECRET) BEFORE the 1.3 API starts if any page will be published. **Changing it later changes every public document link.**
  - Set `FORWARDED_ALLOW_IPS` to the nginx address as the container sees it; prod currently has `*`.
- **Left open**: `api/routers/signing.py` still records the signer IP from the left-most `X-Forwarded-For` (evidence, not rate limiting). I left it alone: it is outside this task and changes signature records. Worth a follow-up using `client_ip()`.

## Follow-up (signer IP and test restore)

Release owner task, Sumit approved 17 Dec 08:30 IST ("Yes, fix both into staging"). Branch `33-trust-followup-signer-ip`, from `origin/staging` 4e81636 (all five 1.3.0 PRs merged). One follow-up PR into staging; the release owner opens, links and merges it. Not merged; no PR opened by me.

- **Fix 1, test only (`4cfc3a1`).**
  - The problem: `test_public_routes_answer_404_without_a_usable_trust_link_secret` blanked the secret, then restored a hard-coded test value. With `TRUST_LINK_SECRET` set in the environment or `api/.env`, every ref it had computed changed, and the last download answered 404. That was the 1 failure in 902.
  - The fix: the test now saves `settings.trust_link_secret` and restores that value.
  - Reproduced the old failure under an env secret (`assert 404 == 200`); the fixed test passes.
  - The other tests that change the secret set a fixed valid value and rely on monkeypatch's undo, which restores the configured value, so they needed no change.
- **Fix 2, signer IP (`20fc668`).**
  - `api/routers/signing.py` `_client_ip()` now uses `api/core/client_ip.py` `client_ip()` with `FORWARDED_ALLOW_IPS` (default `127.0.0.1`, `*` ignored): the right-most hop that is not a trusted proxy, and only when the peer is a trusted proxy. A non-IP result still records NULL instead of a 500.
  - It covers both callers: attestation (`sign_submit`) and the NDA signature (`_sign_nda`).
  - New tests on both paths:
    - attestation: an untrusted peer with a spoofed XFF records the direct peer; through a trusted proxy the real hop is recorded, with spoofed left-most and inner trusted hops skipped; a non-IP peer records NULL and the forged header is not used;
    - NDA: the same untrusted-peer and trusted-proxy cases.
  - `test_signature_captures_the_evidence_chain` now signs through a trusted proxy on loopback. Its header used to come from an untrusted peer, which is exactly what is no longer believed.
- **Tests** (via `trial/cloneenv.sh`, my DB, `SMTP_HOST` empty):
  - Full pytest WITH `TRUST_LINK_SECRET` exported (a test-only value): **907 passed, 1 skipped**.
  - Full pytest WITHOUT it (`env -u`): **907 passed, 1 skipped**.
  - `npx tsc --noEmit`: clean.
  - Playwright `74-trust-page.standalone.spec.ts` (the only trust standalone spec), on 18702/18703: **21/21**.
  - Whole standalone project: **126/126**.
  - No pre-existing failures seen.
- **No DB change, no migration.** For a deployer: signatures made through nginx keep the visitor's real address only once `FORWARDED_ALLOW_IPS` names the nginx address (see `_docker/README.md`). With the image default (`127.0.0.1`), or with `*` (which is ignored), the recorded signer IP is the address nginx connects from, not a client-chosen value.
