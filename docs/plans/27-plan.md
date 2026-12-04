# Issue #27 — Scoped API tokens for machine access

Source: `/workspace/SR/AUDITRAIL/issue-drafts/04-api-tokens.md` (the `gh` CLI is not
authenticated in this environment, so the local draft is the issue body).
Branch `27-scoped-api-tokens`, based on `origin/main` (there is no `staging` branch here).

## Decisions (made here, not asked)

1. **Token format** `ar_live_<43 url-safe chars>` (`secrets.token_urlsafe(32)`). The first
   16 characters are stored as `token_prefix` (unique, indexed) and used for lookup.
2. **Hashing** HMAC-SHA256 with a key derived from `JWT_SECRET` under a purpose label
   (`audit-rail:api-token-hash:v1`). It is a dedicated HMAC, not the argon2 login hasher. The
   token itself has 256 bits of entropy, so a fast keyed hash is enough. Side effect, to be
   documented: rotating `JWT_SECRET` also invalidates every API token.
3. **Permissions** live in `api_token_permissions (token_id, module, action)` and are read
   from the DB on every request, never from the token string. The vocabulary is
   `api/core/permissions.py` `MODULES`.
4. **Who may manage tokens**: a member holding `org.edit` (list needs `org.view`). Machine
   tokens are refused on these routes, because `get_current_user` rejects `kind != member`.
   A token cannot mint another token.
5. **No privilege escalation**: a grant must be a subset of the creator's own permissions
   (super admin has all). Otherwise 400.
6. **Actor link**: `actor_user_id` is optional. A token that grants any non-`view` permission
   MUST be linked to a user, because write routes record `user.user_id` as the author and the
   audit trail needs an actor. Unlinked tokens are read-only. This is stricter than the issue
   text, and I'm calling it out. The link is to `users`, not `people`; a person-level link is
   deferred.
7. **Auth gate**: `get_caller` detects the `ar_live_` prefix and resolves a `Principal` with
   `kind="machine"`, `token_id`, and the token's tenant. A new `require()` dependency accepts
   `member` and `machine`. `get_current_user` still accepts only `member`. So a token only
   reaches routes guarded by `require()`. Routes that only check membership refuse tokens.
8. **Revoked / expired / unknown token** → 401. A linked user who is disabled → 401.
9. **Activity log**: every token use writes `activity.log(action="api_token.used",
   entity_type="api_token", entity_id=<token id>, actor_user_id=<linked user or None>,
   detail={label, method, path})`. The token value is never logged. `activity_log.actor_kind`
   CHECK has no machine value and the table is hash-chained, so I did not change it. Consequence:
   one extra audit row per request made with a token. Noisy, but the issue asks for every use.
10. **last_used_at** is updated on each use in the same transaction.
11. **Schema**: `api_tokens` and `api_token_permissions` in `db/schema.sql`, plus
    `db/migrations/27-api-tokens.sql` (guarded `CREATE ... IF NOT EXISTS`). The drift check in
    `api/main.py` `_REQUIRED_COLUMNS` gets two entries, so boot fails on an old database.
12. **UI**: a new `/admin/api-tokens` page (not `/api-tokens`: Vite proxies every path starting with `/api`, so an SPA route there is never served) ("API tokens" under the Organisation area), linked from the
    nav next to Roles. It is gated on `org.view`. Create dialog shows the raw token once with a
    copy button, and it is gone after close. List shows name, prefix, linked user, permissions,
    last used, expiry and status. Revoke with confirm.

## Work breakdown / commits

1. `db:` schema + migration + drift-check entries. Applied by hand to my own DB `sr_auditrail_27`.
2. `api:` `api/core/api_tokens.py` (generate/parse/hash), auth gate, `require()` change,
   `api/routers/api_tokens.py`, router registration.
3. `tests:` `tests/test_api_tokens.py` — create, copy-once, scope 403, revoke 401, expiry 401,
   escalation 400, actor-link rule, activity row, last_used_at, drift check.
4. `webui:` `/api-tokens` page, route, nav link.
5. `webui e2e:` Playwright spec for the create/copy/revoke flow.
6. `docs:` manual test cases; plan summary at the bottom of this file.

## Test environment

Database `sr_auditrail_test_27` (renamed from `sr_auditrail_27` on the user's instruction so the
conftest name guard accepts it). Ports: UI 18270, API 18271. No other database is used.

## Summary

**What changed**

- `db/schema.sql` and `db/migrations/27-api-tokens.sql`: tables `api_tokens` and
  `api_token_permissions`. Drift-check entries in `api/main.py`.
- `api/core/api_tokens.py`: token format (`ar_live_`), prefix lookup, keyed HMAC.
- `api/core/auth.py`: bearer tokens resolve to a `machine` principal. Revoked, expired, unknown
  or disabled-login tokens get 401. Each use is audited as `api_token.used` under the token label.
- `api/core/permissions.py`: `require()` accepts members and tokens. Token grants are read per
  request. `get_current_user` still refuses tokens.
- `api/routers/api_tokens.py`: list (org.view), create and revoke (org.edit). Member-only.
  Grants cannot exceed the creator's permissions. A write grant needs a linked login.
- `api/routers/assessments.py`: a machine caller takes the member branch.
- `webui/src/pages/admin/ApiTokens.tsx`, route `/admin/api-tokens`, nav link under Roles.
  `Matrix` exported from `people/Roles.tsx` for reuse.

**How to run**

- API: `set -a; . ./api/.env; set +a; .venv/bin/python -m uvicorn api.main:app --port 18271`
- UI: `cd webui && VITE_PORT=18270 VITE_API_TARGET=http://127.0.0.1:18271 npm run dev`
- Tests: `set -a; . ./api/.env; set +a; .venv/bin/python -m pytest -q`
- Browser: see `docs/testcases/27-testcases.md` section 0.

**Test status**

- pytest, full suite: **583 passed, 1 skipped** (includes the 16 new tests in
  `tests/test_api_tokens.py`).
- Playwright `webui/e2e/72-api-tokens.spec.ts`: **2 passed** (run with `--no-deps`, and the
  system Chrome at `/opt/google/chrome/chrome`, because the Playwright-managed browser is not
  installed on this machine). Run against the own stack on 18270/18271. The rest of the browser
  suite was NOT run: it needs the seeded `audit_rail_e2e` database.
- `tsc --noEmit`: clean.
- Manual cases in `docs/testcases/27-testcases.md` are written but NOT walked through by hand.
  Sections 3–6 are checked only by the automated tests.

**Known limits and follow-ups**

- Rotating `JWT_SECRET` invalidates every API token (the hash key derives from it).
- Every token request writes one `activity_log` row. That is noisy, but the issue asks for it.
- Tokens reach only routes that use `require()`. Routes that only check membership refuse them.
- Unlinked tokens are read-only. Write routes that record an author need a linked login.
- Linking is to a login (`users`), not to a `people` record. The issue allowed a person link;
  that is deferred.
- The `activity_log.actor_kind` CHECK has no machine value, so token use is recorded with
  `actor_user_id` (the linked login, or NULL) and the label in `detail`. Adding a value needs a
  change to a hash-chained table; not done here.
